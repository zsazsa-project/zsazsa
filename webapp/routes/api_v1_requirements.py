"""The PIRs and GIRs in the API: what their pages in zsazsa do, as calls.

A caller creates, lists, reads, changes and deletes a requirement, triages a
PIR, adds and removes scope items, sees which collected events the scope
matches and notifies the stakeholders. The calls are on the blueprint of
api_v1.py, which signs the caller in, and follow the rules of the pages in
requirements.py: a new requirement is Pending, a PIR only leaves Pending
through triage, and a rejected one cannot be changed.

Unlike the pages, which only offer what can be chosen, the API checks each
value: a stakeholder has to be registered, a country, sector or threat actor
has to be in its MISP galaxy, and a source or product type has to exist. A
value the requirement already has is always accepted.

Requirements also go out and come in as Markdown, in the format of the export
on their pages (webapp.requirement_markdown). An import takes what it can read
and says in its notes what it left out.
"""

import threading

import config
from analyser import settings
from flask import Response, abort, jsonify, request, url_for

from webapp import audit, matching as _matching, misp_store, requirement_markdown
from webapp.models import (
    FOCUS_CATEGORIES,
    GIR_STATUSES,
    INTEL_LEVELS,
    MOSCOW_PRIORITIES,
    PIR_STATUSES,
    REVIEW_CYCLES,
    TIME_SENSITIVITIES,
    cti_products,
)
from webapp.routes import requirements as pages
from webapp.routes.api_v1 import (
    _chosen,
    _every,
    _iso,
    _one_of,
    _page,
    _read_body,
    _refuse_unless_can_write,
    _techniques,
    _text,
    _text_list,
    bp,
)
from webapp.utils import dedup_lower, matching

# A change reads the requirement and writes it back in several MISP calls, so
# two at once would leave a mix of both.
_write_lock = threading.Lock()

_TRIAGE_KEYS = [key for key, _ in pages.PIR_TRIAGE_CHECKLIST]
_TIMEFRAMES = [key for key, _ in pages.SCOPE_PREVIEW_TIMEFRAME_OPTIONS]

# The scope fields that are chosen from a MISP galaxy.
_GALAXIES = {
    "geographic_scope": lambda: misp_store.galaxy_geography(),
    "sectors": lambda: misp_store.galaxy_sectors(),
    "threat_actors": lambda: misp_store.galaxy_threat_actors(),
    "mitre_attack_techniques": lambda: misp_store.galaxy_mitre_attack_patterns(),
}


# ── Reading the fields ────────────────────────────────────────────────────────

def _required_text(name, value):
    value = _text(name, value)
    if not value:
        abort(422, f"{name} cannot be empty.")
    return value


def _line(name, value):
    value = _text(name, value)
    if len(value.splitlines()) > 1:
        abort(422, f"{name} cannot hold a line break.")
    return value


def _required_line(name, value):
    return _line(name, _required_text(name, value))


def _date(name, value):
    value = _text(name, value)
    if not value:
        return ""
    return requirement_markdown.read_date(value) or abort(422, f"{name} has to be a date, as YYYY-MM-DD.")


def _some_of(choices):
    def parse(name, value):
        entries = _text_list(name, value)
        for entry in entries:
            _one_of(choices)(name, entry)
        return list(dict.fromkeys(entries))
    return parse


def _intel_levels(name, value):
    return _some_of(INTEL_LEVELS)(name, value) or abort(422, f"{name}: {pages.INTEL_LEVEL_REQUIRED}")


def _scope_list(name, value):
    entries = dedup_lower(_text_list(name, value))
    # A scope item is stored as its category and value with a | between them.
    if any("|" in entry for entry in entries):
        abort(422, f"{name}: an entry cannot hold a |.")
    return entries


def _uuid_list(name, value):
    return list(dict.fromkeys(entry.lower() for entry in _text_list(name, value)))


def _sub_questions(name, value):
    if not isinstance(value, list) or not all(isinstance(entry, dict) for entry in value):
        abort(422, f"{name} has to be a list of objects.")
    readers = {"text": _required_line, "assigned_to": _line, "due_date": _date}
    questions = []
    for entry in value:
        unknown = set(entry) - set(readers)
        if unknown or "text" not in entry:
            abort(422, f"{name}: an entry has a text, and can have an assigned_to and a due_date.")
        questions.append({key: read(f"{name}.{key}", entry.get(key, "")) for key, read in readers.items()})
    return questions


_SHARED_FIELDS = {
    "intel_level": _intel_levels,
    "owner_uuid": _text,
    "owner_name": _line,
    "deadline": _line,
    "priority_justification": _text,
    "sub_questions": _sub_questions,
    "geographic_scope": _scope_list,
    "sectors": _scope_list,
    "threat_actors": _scope_list,
    "threat_types": _scope_list,
    "technology": _scope_list,
    "vendor": _scope_list,
    "incident": _scope_list,
    "campaign": _scope_list,
    "mitre_attack_techniques": _techniques,
    "out_of_scope": _text_list,
    "collection_sources": _text_list,
    "output_format": _text_list,
    "distribution": _uuid_list,
    "next_review": _date,
}
# The fields a caller sets on each, and how they are read. What they refer to
# is checked afterwards, in _checked().
_FIELDS = {
    "pir": {
        "question": _required_text,
        "context": _text,
        "linked_gir_uuids": _uuid_list,
        "decision_supported": _line,
        "decision_maker": _text_list,
        "consequence": _text_list,
        "priority": _one_of(MOSCOW_PRIORITIES),
        "time_sensitivity": _one_of(TIME_SENSITIVITIES),
        "time_frame": _line,
        **_SHARED_FIELDS,
    },
    "gir": {
        "topic": _required_line,
        "description": _text,
        "review_cycle": _one_of(REVIEW_CYCLES),
        **_SHARED_FIELDS,
    },
}
# Set on a requirement that exists, as on its edit page: a new one is Pending.
_CHANGE_ONLY_FIELDS = {
    "pir": {
        "status": _one_of(PIR_STATUSES),
        "resolution_note": _text,
        "triage_checklist": _some_of(_TRIAGE_KEYS),
    },
    "gir": {"status": _one_of(GIR_STATUSES)},
}
_REQUIRED = {"pir": ("question", "intel_level"), "gir": ("topic", "intel_level")}
# What the form has selected until something else is chosen.
_DEFAULTS = {
    "pir": {"priority": "Should have", "time_sensitivity": "Standard (<1 month)"},
    "gir": {"review_cycle": "Quarterly"},
}
_SORT = {"sort": ("id", "text", "status", "next_review"), "dir": ("asc", "desc")}
_FILTERS = {
    "pir": {"status": [*PIR_STATUSES, "Rejected"], "intel_level": INTEL_LEVELS, "priority": MOSCOW_PRIORITIES,
            "rejected": ("0", "1")},
    "gir": {"status": GIR_STATUSES, "intel_level": INTEL_LEVELS, "review_cycle": REVIEW_CYCLES,
            "retired": ("0", "1")},
}


def _checked(fields, stored):
    """The fields with what they refer to looked up. ``stored`` has the fields
    of the requirement that is changed, and is empty for a new one."""
    for name in ("geographic_scope", "sectors", "threat_actors"):
        if fields.get(name):
            fields[name] = _from_galaxy(name, fields[name], stored.get(name, []))
    if fields.get("output_format"):
        # "flash alerts" is a Flash intel alert.
        fields["output_format"] = [requirement_markdown.pick(value, cti_products()) or value
                                   for value in fields["output_format"]]
    for name, (offered, what) in {
        "collection_sources": (_collection_sources, "a collection source"),
        "output_format": (cti_products, "a product type"),
        "distribution": (lambda: [s.uuid for s in _stakeholders()], "the UUID of a registered stakeholder"),
        "linked_gir_uuids": (lambda: [g.uuid for g in _every("girs", pages.linkable_girs)],
                             "the UUID of an active GIR"),
    }.items():
        if fields.get(name):
            fields[name] = list(dict.fromkeys(fields[name]))
            known = {*offered(), *stored.get(name, [])}
            for value in fields[name]:
                if value not in known:
                    abort(422, f"{name}: {value} is not {what}.")
    if "owner_uuid" in fields or "owner_name" in fields:
        fields.update(_owner(fields.get("owner_uuid", "").lower(), fields.get("owner_name", ""), stored))
    return fields


def _stakeholders():
    return _every("stakeholders", misp_store.list_stakeholders)


def _collection_sources():
    return [source for group in misp_store.collection_source_groups().values() for source in group]


def _galaxy(name):
    values = _GALAXIES[name]()
    # Empty when MISP could not be asked for it, which is no fault of the caller's.
    if not values:
        abort(503, f"zsazsa cannot read the galaxy of {name} at the moment. Try again shortly.")
    return values


def _from_galaxy(name, entries, stored):
    """The entries as their galaxy spells them."""
    known = {value.strip().lower(): value.strip() for value in [*stored, *_galaxy(name)]}
    for entry in entries:
        if entry.lower() not in known:
            abort(422, f"{name}: {entry} is not in its MISP galaxy. "
                       f"/requirements/scope-values?field={name}&search= finds the values that are.")
    return [known[entry.lower()] for entry in entries]


def _owner(uuid, name, stored):
    """The owner as the form stores one: a registered stakeholder, or only a name."""
    if uuid and name:
        abort(422, "Give owner_uuid for a registered stakeholder or owner_name for anyone else, not both.")
    if not uuid:
        return {"owner_uuid": "", "owner_name": name, "owner_role": ""}
    if uuid == stored.get("owner_uuid"):
        return {field: stored[field] for field in ("owner_uuid", "owner_name", "owner_role")}
    owner = next((s for s in _stakeholders() if s.uuid == uuid), None)
    if owner is None:
        abort(422, f"owner_uuid: {uuid} is not the UUID of a registered stakeholder.")
    return {"owner_uuid": uuid, "owner_name": owner.name, "owner_role": owner.role}


# ── The records ───────────────────────────────────────────────────────────────

def _data(kind, req):
    return misp_store.pir_to_data(req) if kind == "pir" else misp_store.gir_to_data(req)


def _json(kind, req):
    return {"uuid": req.uuid, **_data(kind, req),
            "status": pages.pir_status(req) if kind == "pir" else req.status,
            "scope_items": [{"uuid": fp.uuid, "category": fp.category, "value": fp.value}
                            for fp in req.focus_points],
            "creator": req.creator, "created_at": _iso(req.created_at), "misp_url": req.misp_url}


def _read(kind, uuid):
    return misp_store.get_pir(uuid) if kind == "pir" else misp_store.get_gir(uuid)


def _found(kind, uuid):
    req = _read(kind, str(uuid))
    # One that is not there and one the key cannot see are the same to a caller.
    if req is None:
        abort(404, f"No such {kind.upper()}.")
    return req


def _changeable(kind, uuid):
    req = _found(kind, uuid)
    if kind == "pir" and req.intake_status == "rejected":
        abort(409, f"{req.pir_id} has been rejected and cannot be changed.")
    return req


def _written(kind, uuid, label, action="update", change=""):
    """What follows every write: the audit entry, and matching that reads the
    requirements again."""
    audit.record(action, kind, entity_id=uuid, entity_label=label, details=f"api; {change}" if change else "api")
    _matching.invalidate_cache()


def _as_stored(kind, uuid, label):
    """The requirement as MISP has it after a write. The write went through, so
    a failed read is not an error: the caller gets what it needs to ask again."""
    req = _read(kind, uuid)
    return _json(kind, req) if req else {"uuid": uuid, f"{kind}_id": label}


# ── The calls, the same for a PIR and a GIR ───────────────────────────────────

def _store(kind, fields, made=()):
    """Store a new requirement and return its UUID and id. ``made`` names those
    made before it in the same call, which a refusal has to mention."""
    # The store gives it its id.
    data = {**_DEFAULTS[kind], **fields, f"{kind}_id": "", "status": "Pending"}
    data["focus_points"] = pages.scope_focus_points(data)
    try:
        uuid = misp_store.create_pir(data) if kind == "pir" else misp_store.create_gir(data)
    except RuntimeError as exc:
        before = f" It did take {', '.join(made)}." if made else ""
        abort(502, f"MISP did not take the {kind.upper()}: {exc}.{before}")
    label = data[f"{kind}_id"]
    _written(kind, uuid, label, "create")
    return uuid, label


def create(kind):
    _refuse_unless_can_write()
    fields = _read_body(_FIELDS[kind])
    for name in _REQUIRED[kind]:
        if name not in fields:
            abort(422, f"{name} is required.")
    uuid, label = _store(kind, _checked(fields, {}))
    return jsonify(_as_stored(kind, uuid, label)), 201, {"Location": url_for(f".read_{kind}", uuid=uuid)}


def _listed(kind):
    """The requirements the filters of the query let through, sorted as it asks."""
    chosen = _chosen(_FILTERS[kind])
    order = _chosen(_SORT)
    closed = "rejected" if kind == "pir" else "retired"
    chosen[closed] = chosen.get(closed) == "1"
    if kind == "pir":
        records, tests, sort = misp_store.list_pirs, pages.pir_filters(**chosen), pages.sort_pirs
    else:
        records, tests, sort = misp_store.list_girs, pages.gir_filters(**chosen), pages.sort_girs
    return sort(matching(_every(f"{kind}s", records), tests), order.get("sort"), order.get("dir"))


def list_all(kind):
    return _page(f"{kind}s", _listed(kind), lambda req: _json(kind, req))


def read(kind, uuid):
    return jsonify(_json(kind, _found(kind, uuid)))


def change(kind, uuid):
    _refuse_unless_can_write()
    with _write_lock:
        req = _changeable(kind, uuid)
        stored = _data(kind, req)
        fields = _checked(_read_body({**_FIELDS[kind], **_CHANGE_ONLY_FIELDS[kind]}), stored)
        if kind == "pir" and fields.get("status", req.status) != req.status:
            error = pages.pir_move_error(req, fields["status"])
            if error:
                abort(409, error)
        if not fields:
            return jsonify(_json(kind, req))
        data = {**stored, **fields}
        # Writing the scope items again takes a MISP call for each.
        if fields.keys() & set(pages.SCOPE_FP_FIELDS.values()):
            # An older record can have a scope item that is not in its scope list.
            for fp in req.focus_points:
                field = pages.SCOPE_FP_FIELDS.get(fp.category)
                if field and field not in fields:
                    data[field] = dedup_lower([*data[field], fp.value])
            data["focus_points"] = pages.scope_focus_points(data, req.focus_points)
        try:
            if kind == "pir":
                misp_store.update_pir(req.uuid, data)
            else:
                misp_store.update_gir(req.uuid, data)
        except RuntimeError as exc:
            abort(502, f"MISP did not take all of the change: {exc}")
    label = stored[f"{kind}_id"]
    _written(kind, req.uuid, label)
    return jsonify(_as_stored(kind, req.uuid, label))


def delete(kind, uuid):
    _refuse_unless_can_write()
    with _write_lock:
        req = _found(kind, uuid)
        try:
            if kind == "pir":
                misp_store.delete_pir(req.uuid)
            else:
                misp_store.delete_gir(req.uuid)
        except RuntimeError as exc:
            abort(502, f"MISP did not delete the {kind.upper()}: {exc}")
    _written(kind, req.uuid, _matching.requirement_id(req), "delete")
    return "", 204


def add_scope_item(kind, uuid):
    _refuse_unless_can_write()
    item = _read_body({"category": _one_of(FOCUS_CATEGORIES), "value": _required_text})
    if len(item) < 2:
        abort(422, "category and value are required.")
    category = item["category"]
    field = pages.SCOPE_FP_FIELDS[category]
    value = _checked({field: _scope_list("value", [item["value"]])}, {})[field][0]
    with _write_lock:
        req = _changeable(kind, uuid)
        if any(fp.category == category and fp.value.lower() == value.lower() for fp in req.focus_points):
            abort(409, f"{value} is already in the scope.")
        _change_scope(lambda: misp_store.add_focus_point_with_scope(req.uuid, category, value), req)
    label = _matching.requirement_id(req)
    _written(kind, req.uuid, label, change=f"scope: added {category} {value}")
    return jsonify(_as_stored(kind, req.uuid, label)), 201


def remove_scope_item(kind, uuid, item):
    _refuse_unless_can_write()
    with _write_lock:
        req = _changeable(kind, uuid)
        fp = next((fp for fp in req.focus_points if fp.uuid == str(item)), None)
        if fp is None:
            abort(404, "No such scope item.")
        _change_scope(lambda: misp_store.remove_focus_point_with_scope(req.uuid, fp.uuid), req)
    _written(kind, req.uuid, _matching.requirement_id(req), change=f"scope: removed {fp.category} {fp.value}")
    return "", 204


def _change_scope(write, req):
    try:
        write()
        misp_store.sync_scope_tags_from_store(req.uuid)
    except RuntimeError as exc:
        abort(502, f"MISP did not take all of the change: {exc}")


def list_scope_matches(kind, uuid):
    """The collected events the scope matches, as the scope preview shows them."""
    _, hours = pages.scope_preview_timeframe(_chosen({"timeframe": _TIMEFRAMES}).get("timeframe"))
    terms = pages.scope_terms(_found(kind, uuid))
    return _page("matches", misp_store.preview_scope_matches(terms, timeframe_hours=hours), dict)


# ── Markdown ──────────────────────────────────────────────────────────────────

def _markdown(kind, reqs):
    girs = _every("girs", misp_store.list_girs) if any(getattr(r, "linked_gir_uuids", None) for r in reqs) else []
    return Response(requirement_markdown.export(kind, reqs, _stakeholders(), girs), mimetype="text/markdown")


def export_all(kind):
    answer = _markdown(kind, _listed(kind))
    audit.record("export", f"{kind}s", details="api")
    return answer


def export_one(kind, uuid):
    req = _found(kind, uuid)
    answer = _markdown(kind, [req])
    audit.record("export", kind, entity_id=req.uuid, entity_label=_matching.requirement_id(req), details="api")
    return answer


def _named(name):
    """What an entry of a list can be called in Markdown, as (name, value) pairs."""
    if name == "mitre_attack_techniques":
        techniques = _galaxy(name)
        return [(t, t) for t in techniques] + [(misp_store.technique_id(t), t) for t in techniques]
    if name in _GALAXIES:
        return [(v.strip(), v.strip()) for v in _galaxy(name)]
    if name == "collection_sources":
        return [(s, s) for s in _collection_sources()]
    if name in ("distribution", "owner"):
        return [(key, s.uuid) for s in _stakeholders() for key in (s.name, s.uuid)]
    girs = _every("girs", pages.linkable_girs)
    # An id alone names a GIR of this zsazsa. With a topic, as in an export, the
    # topic decides, as the same id is another GIR in another zsazsa.
    return [(key, g.uuid) for g in girs for key in (g.gir_id, g.topic, f"{g.gir_id}: {g.topic}", g.uuid)]


def _resolve(name, entries, notes):
    """The values the entries of a list name. One that names none, or more than
    one, is left out with a note."""
    known = {}
    for key, value in _named(name):
        if key:
            known.setdefault(key.lower(), set()).add(value)
    values = []
    for entry in entries:
        found = known.get(entry.lower())
        if not found and name == "linked_gir_uuids" and ":" in entry:
            found = known.get(entry.partition(":")[2].strip().lower())
        if not found:
            notes.append(f"{name}: {entry} was left out, as zsazsa does not know it.")
        elif len(found) > 1:
            notes.append(f"{name}: {entry} was left out, as it names more than one.")
        else:
            values += found
    return dedup_lower(values)


def _from_markdown(kind, raw, notes):
    """The fields parse() read, as the store takes them."""
    fields = {}
    for name, value in raw.items():
        if name == "status":
            if value != "Pending":
                notes.append(f"status: {value} was left out, as a new {kind.upper()} is Pending.")
        elif name == "resolution_note":
            notes.append("resolution_note was left out, as it is for a PIR that exists.")
        elif name == "owner":
            uuid = _resolve(name, [value], [])
            fields.update(_owner(uuid[0] if uuid else "", "" if uuid else value, {}))
        elif name == "intel_level":
            fields[name] = [level for level in INTEL_LEVELS if level.lower() in " ".join(value).lower()]
            notes += [f"intel_level: {entry} was left out, as it is not one of {', '.join(INTEL_LEVELS)}."
                      for entry in value if not any(level.lower() in entry.lower() for level in INTEL_LEVELS)]
        elif name in ("priority", "time_sensitivity", "review_cycle"):
            choices = {"priority": MOSCOW_PRIORITIES, "time_sensitivity": TIME_SENSITIVITIES,
                       "review_cycle": REVIEW_CYCLES}[name]
            fields[name] = requirement_markdown.pick(value, choices)
            if not fields[name]:
                fields[name] = _DEFAULTS[kind][name]
                notes.append(f"{name}: {value} is not one of {', '.join(choices)}; it is {fields[name]}.")
        elif name == "output_format":
            fields[name] = []
            for entry in value:
                product = requirement_markdown.pick(entry, cti_products())
                if product:
                    fields[name].append(product)
                else:
                    notes.append(f"output_format: {entry} was left out, as it names no single product type.")
            fields[name] = list(dict.fromkeys(fields[name]))
        elif name == "next_review":
            fields[name] = requirement_markdown.read_date(value)
            if not fields[name]:
                notes.append(f"next_review: {value} was left out, as it is not a date as YYYY-MM-DD.")
        elif name in _GALAXIES or name in ("collection_sources", "distribution", "linked_gir_uuids"):
            fields[name] = _resolve(name, value, notes)
        elif name in pages.SCOPE_FP_FIELDS.values():
            fields[name] = dedup_lower([entry for entry in value if "|" not in entry])
            notes += [f"{name}: {entry} was left out, as it has a |." for entry in value if "|" in entry]
        else:
            fields[name] = value
    return fields


def import_markdown(kind):
    """Create the requirements of a Markdown text. Nothing is created when one
    of them lacks what is required, and one zsazsa has already is skipped."""
    _refuse_unless_can_write()
    body = _read_body({"markdown": _required_text, "dry_run": _true_or_false})
    if "markdown" not in body:
        abort(422, "markdown is required.")
    main = requirement_markdown.MAIN_FIELD[kind]
    try:
        parsed = requirement_markdown.parse(kind, body["markdown"])
    except ValueError as exc:
        abort(422, f"markdown: {exc}")
    read = []
    for raw, notes in parsed:
        fields = _from_markdown(kind, raw, notes)
        for name in _REQUIRED[kind]:
            if not fields.get(name):
                abort(422, f"{name} is required, and {kind.upper()} {len(read) + 1} in the text "
                           f"({fields.get(main, 'without a ' + main)[:100]}) has none. Nothing was created.")
        read.append((fields, notes))
    if not read:
        abort(422, f"markdown: there is no {kind.upper()} in it.")
    with _write_lock:
        known = {_comparable(_text_of(kind, r)): (r.uuid, _matching.requirement_id(r))
                 for r in _every(f"{kind}s", misp_store.list_pirs if kind == "pir" else misp_store.list_girs)}
        answers, made = [], []
        for fields, notes in read:
            answer = {"result": "read", "uuid": "", "id": "", "fields": fields, "notes": notes}
            text = _comparable(fields[main])
            if text in known:
                answer["result"], (answer["uuid"], answer["id"]) = "exists", known[text]
            elif not body.get("dry_run"):
                known[text] = answer["uuid"], answer["id"] = _store(kind, fields, made)
                answer["result"] = "created"
                made.append(answer["id"])
            answers.append(answer)
    return jsonify({"requirements": answers}), 201 if made else 200


def _text_of(kind, req):
    return req.question if kind == "pir" else req.topic


def _comparable(text):
    """A question or topic as two are compared: the pages store another line
    break than an import has."""
    return " ".join(text.split()).lower()


def _true_or_false(name, value):
    if not isinstance(value, bool):
        abort(422, f"{name} has to be true or false.")
    return value


# ── Notifications ─────────────────────────────────────────────────────────────

def preview_notification(kind, uuid):
    return jsonify(pages.notification_preview(kind, _found(kind, uuid)))


def send_notification(kind, uuid):
    _refuse_unless_can_write()
    body = _read_body({"markdown": _text})
    req = _found(kind, uuid)
    preview = pages.notification_preview(kind, req)
    if not preview["recipient_count"]:
        abort(409, f"{_matching.requirement_id(req)} has no stakeholder in its distribution to notify.")
    pages.send_notification(kind, req, body.get("markdown", ""))
    return jsonify({**preview, "markdown": body.get("markdown") or preview["markdown"]}), 202


_CALLS = (
    ("", "POST", "create", create),
    ("", "GET", "list", list_all),
    ("/markdown", "GET", "export", export_all),
    ("/markdown", "POST", "import", import_markdown),
    ("/<uuid:uuid>/markdown", "GET", "export_one", export_one),
    ("/<uuid:uuid>", "GET", "read", read),
    ("/<uuid:uuid>", "PATCH", "change", change),
    ("/<uuid:uuid>", "DELETE", "delete", delete),
    ("/<uuid:uuid>/scope-items", "POST", "add_scope_item", add_scope_item),
    ("/<uuid:uuid>/scope-items/<uuid:item>", "DELETE", "remove_scope_item", remove_scope_item),
    ("/<uuid:uuid>/scope-matches", "GET", "scope_matches", list_scope_matches),
    ("/<uuid:uuid>/notification", "GET", "preview_notification", preview_notification),
    ("/<uuid:uuid>/notification", "POST", "send_notification", send_notification),
)
for _kind in ("pir", "gir"):
    for _path, _method, _name, _view in _CALLS:
        bp.add_url_rule(f"/{_kind}s{_path}", f"{_name}_{_kind}", _view, methods=[_method], defaults={"kind": _kind})


# ── Triage, and what a requirement can be given ───────────────────────────────

@bp.route("/pirs/<uuid:uuid>/triage", methods=["POST"])
def triage_pir(uuid):
    _refuse_unless_can_write()
    body = _read_body({"decision": _one_of(pages.TRIAGE_DECISIONS), "reason": _text, "linked_pir_uuid": _text,
                       "triage_checklist": _some_of(_TRIAGE_KEYS)})
    if "decision" not in body:
        abort(422, "decision is required.")
    with _write_lock:
        pir = _found("pir", uuid)
        if not pages.awaits_triage(pir):
            abort(409, f"{pir.pir_id} has already been triaged.")
        decision, reason, linked = body["decision"], body.get("reason", ""), body.get("linked_pir_uuid", "")
        target = misp_store.get_pir(linked) if decision == "merged" and linked else None
        error = pages.triage_error(pir, decision, reason, target)
        if error:
            abort(422, error)
        try:
            pages.take_triage_decision(pir, decision, reason, target,
                                       body.get("triage_checklist", pir.triage_checklist), details="api")
        except RuntimeError as exc:
            abort(502, f"MISP did not take all of the change: {exc}")
    return jsonify(_as_stored("pir", pir.uuid, pir.pir_id))


@bp.route("/requirements/options")
def requirement_options():
    """What the forms offer, so a caller can fill in a PIR or a GIR."""
    return jsonify({
        "intel_levels": INTEL_LEVELS,
        "priorities": MOSCOW_PRIORITIES,
        "time_sensitivities": TIME_SENSITIVITIES,
        "review_cycles": REVIEW_CYCLES,
        "pir_statuses": PIR_STATUSES,
        "gir_statuses": GIR_STATUSES,
        "triage_decisions": pages.TRIAGE_DECISIONS,
        "triage_checklist": dict(pages.PIR_TRIAGE_CHECKLIST),
        "scope_categories": FOCUS_CATEGORIES,
        "output_formats": cti_products(),
        "collection_sources": _collection_sources(),
        "stakeholders": [{"uuid": s.uuid, "name": s.name, "role": s.role, "organization": s.organization}
                         for s in _stakeholders()],
        "analyser": {
            "makes_alerts": bool(getattr(config, "ANALYSER_FLASH_INTEL", True)),
            "makes_briefings": bool(getattr(config, "ANALYSER_DAILY_BRIEFING", False)),
            "alert_min_priority": settings.get("ANALYSER_ALERT_MIN_PRIORITY"),
        },
    })


@bp.route("/requirements/scope-values")
def list_scope_values():
    """The galaxy values a scope field can have, those with ``search`` in them when it is given."""
    field = _chosen({"field": list(_GALAXIES)}).get("field") or abort(422, "field is required.")
    search = request.args.get("search", "").strip().lower()
    return _page("values", [v.strip() for v in _galaxy(field) if search in v.lower()], str)
