"""The RFIs in the API: what their pages in zsazsa do, as calls.

A caller creates, lists, reads, changes, deletes and exports an RFI, triages
it, records the response and the feedback, moves its status and sends the
notification. The calls are on the blueprint of api_v1.py, which signs the
caller in, and follow the rules of the pages in rfi.py: a new RFI is New, it
only leaves New through triage, a response waits for the triage, and sending
the response takes MISP's publish right.

An RFI is handed out under the strictest TLP of its output formats, TLP:AMBER
when it has none, and no call gives it one above API_MAX_TLP. Its notes and
attachments are read with it; adding them stays with its page.
"""

import threading
from functools import partial

from flask import Response, abort, jsonify, url_for

from webapp import audit, misp_session, misp_store
from webapp.models import TLP_LEVELS, cti_products
from webapp.routes import rfi as pages
from webapp.routes.api_v1 import (
    _chosen,
    _every,
    _iso,
    _one_of,
    _page,
    _read_body,
    _refuse_above_ceiling,
    _refuse_unless_can_write,
    _text,
    bp,
    handed_out,
)
from webapp.routes.api_v1_requirements import _date, _line, _owner, _required_line, _required_text, _some_of
from webapp.routes.export import rfis_markdown
from webapp.utils import matching

# A change reads the RFI and writes it back whole, so two at once would leave
# a mix of both.
_write_lock = threading.Lock()

_TRIAGE_KEYS = [key for key, _ in pages.RFI_TRIAGE_CHECKLIST]
_CONFIDENCE = [entry[0] for entry in misp_store.ESTIMATIVE_CONFIDENCE]
_SORT = {"sort": ("id", "question", "status", "requester", "sla"), "dir": ("asc", "desc")}
_FILTERS = {"status": pages.RFI_STATUSES, "priority": pages.RFI_PRIORITIES, "sla": pages.SLA_LABELS,
            "closed": ("0", "1")}


def _blank_or(choices):
    """One of ``choices``, or empty to clear the field."""
    pick = _one_of([choice for choice in choices if choice])

    def parse(name, value):
        return pick(name, value) if _text(name, value) else ""
    return parse


def _output_formats(name, value):
    if not isinstance(value, list) or not all(isinstance(e, dict) and set(e) == {"format", "tlp"} for e in value):
        abort(422, f"{name} has to be a list of objects, each with a format and a tlp.")
    return [{"format": _required_line(f"{name}.format", e["format"]),
             "tlp": _one_of(TLP_LEVELS)(f"{name}.tlp", e["tlp"])} for e in value]


# The fields a caller sets, and how they are read. What they refer to is checked
# afterwards, in _checked().
_FIELDS = {
    "question": _required_text,
    "context": _text,
    "requester_name": _line,
    "requester_team": _line,
    "owner_uuid": _text,
    "owner_name": _line,
    "priority": _one_of(pages.RFI_PRIORITIES),
    "assigned_analyst": _line,
    "due_date": _date,
    "linked_pir_uuid": _text,
    "linked_gir_uuid": _text,
    "output_format_list": _output_formats,
}
# Set on an RFI that exists, as on its page: a new one is New.
_CHANGE_ONLY_FIELDS = {
    "status": _one_of(pages.RFI_STATUSES),
    "triage_checklist": _some_of(_TRIAGE_KEYS),
    "response": _text,
    "response_confidence": _blank_or(_CONFIDENCE),
    "feedback_requirement_met": _blank_or(pages.FEEDBACK_REQUIREMENT),
    "feedback_on_time": _blank_or(pages.FEEDBACK_ON_TIME),
    "feedback_usefulness": _blank_or(pages.FEEDBACK_USEFULNESS),
    "feedback_suggestions": _text,
}


def _checked(fields, stored):
    """The fields with what they refer to looked up. ``stored`` has the fields
    of the RFI that is changed, and is empty for a new one."""
    if "owner_uuid" in fields or "owner_name" in fields:
        owner = _owner(fields.get("owner_uuid", "").lower(), fields.get("owner_name", ""), stored)
        fields.update(owner_uuid=owner["owner_uuid"], owner_name=owner["owner_name"])
    for name in ("linked_pir_uuid", "linked_gir_uuid"):
        if name in fields:
            fields[name] = fields[name].lower()
    pir, gir = fields.get("linked_pir_uuid"), fields.get("linked_gir_uuid")
    selectable = partial(misp_store.list_selectable_pirs, stored.get("linked_pir_uuid"))
    if pir and pir not in {p.uuid for p in _every("PIRs", selectable)}:
        abort(422, f"linked_pir_uuid: {pir} is not an active PIR.")
    if gir and gir not in {stored.get("linked_gir_uuid"), *(g.uuid for g in _every("GIRs", misp_store.list_girs))}:
        abort(422, f"linked_gir_uuid: {gir} is not a GIR.")
    known = {*cti_products(), *(f["format"] for f in stored.get("output_format_list", []))}
    for entry in fields.get("output_format_list", []):
        if entry["format"] not in known:
            abort(422, f"output_format_list: {entry['format']} is not a product type.")
    if fields.get("output_format_list"):
        # The strictest of them is the TLP of the RFI, as the store reads it.
        _refuse_above_ceiling(misp_store.strictest_tlp([f["tlp"] for f in fields["output_format_list"]]), "an RFI")
    return fields


# ── The records ───────────────────────────────────────────────────────────────

def _json(rfi):
    return {
        "uuid": rfi.uuid, **pages.rfi_data(rfi),
        "tlp": rfi.deliverable_tlp, "sla": pages.sla_of(rfi),
        "triaged_by": rfi.triaged_by, "triaged_at": rfi.triaged_at, "triage_checklist": rfi.triage_checklist,
        "rejection_reason": rfi.rejection_reason,
        "notes": [{"title": n.title, "content": n.content, "date": n.date} for n in rfi.notes],
        "attachments": [{"uuid": a.uuid, "filename": a.filename} for a in rfi.attachments],
        "creator": rfi.creator, "created_at": _iso(rfi.created_at), "misp_url": rfi.misp_url,
    }


def _found(uuid):
    rfi = misp_store.get_rfi(str(uuid))
    # One that is not there and one the key or API_MAX_TLP cannot see are the same to a caller.
    if rfi is None or not handed_out(rfi.deliverable_tlp):
        abort(404, "No such RFI.")
    return rfi


def _as_stored(uuid, rfi_id):
    """The RFI as MISP has it after a write. The write went through, so a
    failed read is not an error: the caller gets what it needs to ask again."""
    rfi = misp_store.get_rfi(uuid)
    return _json(rfi) if rfi else {"uuid": uuid, "rfi_id": rfi_id}


def _listed():
    """The RFIs the filters of the query let through, sorted as it asks."""
    chosen = _chosen(_FILTERS)
    order = _chosen(_SORT)
    tests = pages.rfi_filters(chosen.get("status", ""), chosen.get("priority", ""), chosen.get("sla", ""),
                              chosen.get("closed") == "1")
    return pages.sort_rfis(matching(_every("RFIs", misp_store.list_rfis), tests), order.get("sort"), order.get("dir"))


def _audited(action, rfi_uuid, rfi_id, change=""):
    audit.record(action, "rfi", entity_id=rfi_uuid, entity_label=rfi_id, details=f"api; {change}" if change else "api")


# ── The calls ─────────────────────────────────────────────────────────────────

@bp.route("/rfis", methods=["POST"])
def create_rfi():
    _refuse_unless_can_write()
    fields = _read_body(_FIELDS)
    if "question" not in fields:
        abort(422, "question is required.")
    # The store gives it its id. Without a due date it gets that of the SLA, as on the form.
    data = {"priority": "Medium", **_checked(fields, {}), "rfi_id": "", "status": "New"}
    data["due_date"] = data.get("due_date") or pages.suggested_due_date(data["priority"])
    try:
        uuid = misp_store.create_rfi(data)
    except RuntimeError as exc:
        abort(502, f"MISP did not take the RFI: {exc}")
    _audited("create", uuid, data["rfi_id"])
    return jsonify(_as_stored(uuid, data["rfi_id"])), 201, {"Location": url_for(".read_rfi", uuid=uuid)}


@bp.route("/rfis", methods=["GET"])
def list_rfis():
    return _page("rfis", _listed(), _json, tlp=lambda rfi: rfi.deliverable_tlp)


@bp.route("/rfis/<uuid:uuid>", methods=["GET"])
def read_rfi(uuid):
    return jsonify(_json(_found(uuid)))


@bp.route("/rfis/<uuid:uuid>", methods=["PATCH"])
def change_rfi(uuid):
    _refuse_unless_can_write()
    with _write_lock:
        rfi = _found(uuid)
        stored = pages.rfi_data(rfi)
        fields = _checked(_read_body({**_FIELDS, **_CHANGE_ONLY_FIELDS}), stored)
        if fields.get("status", rfi.status) != rfi.status:
            error = pages.move_error(rfi, fields["status"])
            if error:
                abort(409, error)
        if rfi.status == "New" and fields.keys() & {"response", "response_confidence"}:
            abort(409, "Triage this RFI before recording a response.")
        if not fields:
            return jsonify(_json(rfi))
        try:
            misp_store.update_rfi(rfi.uuid, {**stored, **fields})
        except ValueError:
            abort(404, "No such RFI.")
        except RuntimeError as exc:
            abort(502, f"MISP did not take all of the change: {exc}")
    _audited("update", rfi.uuid, rfi.rfi_id, ", ".join(fields))
    return jsonify(_as_stored(rfi.uuid, rfi.rfi_id))


@bp.route("/rfis/<uuid:uuid>", methods=["DELETE"])
def delete_rfi(uuid):
    _refuse_unless_can_write()
    with _write_lock:
        rfi = _found(uuid)
        try:
            misp_store.delete_rfi(rfi.uuid)
        except RuntimeError as exc:
            abort(502, f"MISP did not delete the RFI: {exc}")
    _audited("delete", rfi.uuid, rfi.rfi_id)
    return "", 204


@bp.route("/rfis/<uuid:uuid>/triage", methods=["POST"])
def triage_rfi(uuid):
    _refuse_unless_can_write()
    body = _read_body({"decision": _one_of(pages.TRIAGE_DECISIONS), "reason": _text,
                       "triage_checklist": _some_of(_TRIAGE_KEYS)})
    if "decision" not in body:
        abort(422, "decision is required.")
    with _write_lock:
        rfi = _found(uuid)
        if rfi.status != "New":
            abort(409, f"{rfi.rfi_id} has already been triaged.")
        decision, reason = body["decision"], body.get("reason", "")
        error = pages.triage_error(rfi, decision, reason)
        if error:
            abort(422, error)
        try:
            pages.take_triage_decision(rfi, decision, reason, body.get("triage_checklist", rfi.triage_checklist),
                                       details="api")
        except ValueError:
            abort(404, "No such RFI.")
        except RuntimeError as exc:
            abort(502, f"MISP did not take all of the change: {exc}")
    return jsonify(_as_stored(rfi.uuid, rfi.rfi_id))


# ── Markdown and notifications ────────────────────────────────────────────────

@bp.route("/rfis/markdown")
def export_rfis():
    shown = [rfi for rfi in _listed() if handed_out(rfi.deliverable_tlp)]
    answer = Response(rfis_markdown(shown), mimetype="text/markdown")
    audit.record("export", "rfis", details="api")
    return answer


@bp.route("/rfis/<uuid:uuid>/markdown")
def export_rfi(uuid):
    rfi = _found(uuid)
    answer = Response(rfis_markdown([rfi]), mimetype="text/markdown")
    audit.record("export", "rfi", entity_id=rfi.uuid, entity_label=rfi.rfi_id, details="api")
    return answer


def _triaged(uuid):
    rfi = _found(uuid)
    if rfi.status == "New":
        abort(409, "Triage this RFI before notifying stakeholders.")
    return rfi


@bp.route("/rfis/<uuid:uuid>/notification", methods=["GET"])
def preview_rfi_notification(uuid):
    return jsonify(pages.notification_preview(_triaged(uuid)))


@bp.route("/rfis/<uuid:uuid>/notification", methods=["POST"])
def send_rfi_notification(uuid):
    _refuse_unless_can_write()
    body = _read_body({"markdown": _text})
    rfi = _triaged(uuid)
    # Sending the response takes the same right as delivering a product.
    if rfi.response and not misp_session.current_user_can_publish():
        abort(403, misp_session.publish_denied_message("send the response to an RFI"))
    # Built once, so the reply names those the job sends to.
    prepared = pages.notification(rfi)
    preview = pages.notification_preview(rfi, prepared)
    if not preview["recipient_count"]:
        abort(409, f"{rfi.rfi_id} has no stakeholder to notify. {preview['not_cleared']}".strip())
    pages.send_notification(rfi, body.get("markdown", ""), prepared)
    return jsonify({**preview, "markdown": body.get("markdown") or preview["markdown"]}), 202


@bp.route("/rfis/options")
def rfi_options():
    """What the form offers, so a caller can fill in an RFI."""
    return jsonify({
        "priorities": pages.RFI_PRIORITIES,
        "statuses": pages.RFI_STATUSES,
        "sla_days": misp_store.RFI_SLA_DAYS,
        "sla_states": pages.SLA_LABELS,
        "triage_decisions": pages.TRIAGE_DECISIONS,
        "triage_checklist": dict(pages.RFI_TRIAGE_CHECKLIST),
        "response_confidences": _CONFIDENCE,
        "feedback_requirement_met": pages.FEEDBACK_REQUIREMENT,
        "feedback_on_time": pages.FEEDBACK_ON_TIME,
        "feedback_usefulness": pages.FEEDBACK_USEFULNESS,
        "output_formats": cti_products(),
        "tlp_levels": TLP_LEVELS,
        "stakeholders": [{"uuid": s.uuid, "name": s.name, "role": s.role}
                         for s in _every("stakeholders", misp_store.list_stakeholders)],
        "pirs": [{"uuid": p.uuid, "pir_id": p.pir_id, "question": p.question}
                 for p in _every("PIRs", misp_store.list_selectable_pirs)],
        "girs": [{"uuid": g.uuid, "gir_id": g.gir_id, "topic": g.topic} for g in _every("GIRs", misp_store.list_girs)],
    })
