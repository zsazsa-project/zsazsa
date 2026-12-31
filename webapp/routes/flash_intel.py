"""Flash Intel Alert (FIA) routes.

Manual wizard for creating and reviewing flash intel alerts. Auto-generated
drafts from the analyser pipeline land in the same review queue.
"""

import logging
from types import SimpleNamespace
from urllib.parse import quote

import config as _cfg

from flask import Blueprint, flash, jsonify, redirect, render_template, request, url_for, Response

from webapp import audit, branding, misp_session, misp_store, notify_jobs, product_log
from webapp.models import STAKEHOLDER_ROLES, TLP_LEVELS
from webapp.starter_templates import flash_intel_templates
from webapp.utils import (TLP_NAMES, markdown_list, matching, md_to_html, ordered_counts, review_answer, sort_products,
                          tlp_counts)
from webapp.routes import data_collection
from webapp.routes.source_event_utils import (
    flattened_references,
    linked_pir_uuid,
    lookup_source_event_meta,
    normalise_source_event_rows,
    parse_source_tokens,
    product_source_events,
    source_event_references,
    source_event_urls_only,
    source_tag_values,
    source_tlp,
    stored_source_pairs,
)

logger = logging.getLogger(__name__)

bp = Blueprint("flash_intel", __name__, url_prefix="/products/flash-intel")


@bp.route("/source-event-meta")
def source_event_meta():
    return lookup_source_event_meta(request.args, include_tlp=True)


def _form_data(form, fia_id=""):
    source_event_refs = form.getlist("source_event_url_item") or form.getlist("source_event_uuid_item")
    source_event_servers = form.getlist("source_event_server_item")
    source_event_uuids, source_event_hints = normalise_source_event_rows(source_event_refs, source_event_servers)

    return {
        "fia_id": fia_id,
        "title": form.get("title", "").strip(),
        "audience": ", ".join(form.getlist("audience")),
        "tlp": form.get("tlp", "amber"),
        "summary": form.get("summary", ""),
        "action_required": form.get("action_required", ""),
        # Markdown, kept line for line as written: blank lines and indents are
        # its paragraphs and nested lists.
        "what_happened": (form.get("what_happened") or "").strip().splitlines(),
        "source_description": form.get("source_description", ""),
        "source_reliability": form.get("source_reliability", ""),
        "information_credibility": form.get("information_credibility", ""),
        "likely_impact": form.get("likely_impact", ""),
        "affected_assets": form.get("affected_assets", ""),
        "actor_types": form.getlist("actor_types"),
        "actor_context": form.get("actor_context", ""),
        "write_up": form.get("write_up", ""),
        "mitre_attack_techniques": form.getlist("mitre_attack_techniques"),
        "geographic_scope": form.getlist("geographic_scope"),
        "sectors": form.getlist("sectors"),
        "threat_actors": form.getlist("threat_actors"),
        "threat_types": form.getlist("threat_types"),
        "technology": form.getlist("technology"),
        "vendor": form.getlist("vendor"),
        "incident": form.getlist("incident"),
        "campaign": form.getlist("campaign"),
        "actions_immediate": misp_store._split_lines(form.get("actions_immediate")),
        "actions_near_term": misp_store._split_lines(form.get("actions_near_term")),
        "mitre_techniques": misp_store._split_lines(form.get("mitre_techniques")),
        "hunting_hypotheses": misp_store._split_lines(form.get("hunting_hypotheses")),
        "detection_rules": misp_store._split_lines(form.get("detection_rules")),
        "external_references": [r.strip() for r in misp_store._split_lines(form.get("external_references"))
                                 if r.strip() and r.strip().startswith(("http://", "https://"))],
        "intelligence_gaps": form.get("intelligence_gaps", ""),
        "feedback_deadline": form.get("feedback_deadline") or "",
        "author": form.get("author", ""),
        "source_event_uuids": source_event_uuids,
        "source_event_hints": source_event_hints,
        "context_tags": form.getlist("context_tags"),
        "linked_pir_uuid": form.get("linked_pir_uuid", ""),
        "review_state": form.get("review_state", misp_store.FIA_REVIEW_DRAFT),
    }


def _wizard_context(fia=None, source_events=None):
    return {
        "fia": fia,
        "audiences": misp_store.FIA_AUDIENCES,
        "tlp_levels": TLP_LEVELS,
        "reliabilities": misp_store.FIA_RELIABILITIES,
        "credibilities": misp_store.FIA_CREDIBILITIES,
        "review_states": misp_store.FIA_REVIEW_STATES,
        "geo_items": misp_store.galaxy_geography(),
        "sector_items": misp_store.galaxy_sectors(),
        "threat_actor_items": misp_store.galaxy_threat_actors(),
        "threat_actor_types": getattr(_cfg, "THREAT_ACTOR_TYPES", []),
        "mitre_attack_items": misp_store.galaxy_mitre_attack_patterns(),
        "action_presets_immediate": getattr(_cfg, "RECOMMENDED_ACTIONS_IMMEDIATE", []),
        "action_presets_near_term": getattr(_cfg, "RECOMMENDED_ACTIONS_NEAR_TERM", []),
        "pirs": misp_store.list_selectable_pirs(linked_pir_uuid(fia)),
        "source_event_tags": sorted({t for ev in (source_events or []) for t in ev.get("tags", [])}),
        "source_tlps": {ev["uuid"]: source_tlp(ev) for ev in source_events or []},
        "can_publish": misp_session.current_user_can_publish(),
    }


def _extract_scope_from_tags(source_events):
    """Extract geographic, sector, and threat-actor scope from source event galaxy tags."""
    return (
        source_tag_values(source_events, 'misp-galaxy:country=', 'misp-galaxy:target-information='),
        source_tag_values(source_events, 'misp-galaxy:sector='),
        source_tag_values(source_events, 'misp-galaxy:threat-actor='),
        source_tag_values(source_events, 'misp-galaxy:mitre-attack-pattern='),
    )


def _seed_from_sources(source_uuids, source_hints=None):
    """Build a partial FIA seed from one or more source event UUIDs."""
    if not source_uuids:
        return None, []
    source_hints = source_hints or {}
    source_events = misp_store.fetch_source_events(source_uuids, source_hints, strict_source=bool(source_hints))
    title = source_events[0]["info"] if source_events else ""
    labels = list(dict.fromkeys(ev["source_label"] for ev in source_events if ev.get("source_label")))
    geographic_scope, sectors, threat_actors, mitre_attack_techniques = _extract_scope_from_tags(source_events)
    seed = SimpleNamespace(
        fia_id="",
        title=title,
        audience="", tlp=misp_store.strictest_tlp(["amber", *map(source_tlp, source_events)]),
        summary="", action_required="",
        what_happened=[], source_description=", ".join(labels),
        source_reliability="", information_credibility="",
        likely_impact="", affected_assets="", actor_types=[], actor_context="",
        write_up="",
        mitre_attack_techniques=mitre_attack_techniques,
        geographic_scope=geographic_scope, sectors=sectors, threat_actors=threat_actors,
        threat_types=[], technology=[], vendor=[], incident=[], campaign=[],
        actions_immediate=[], actions_near_term=[],
        mitre_techniques=[], hunting_hypotheses=[], detection_rules=[],
        external_references=[], intelligence_gaps="", feedback_deadline=None,
        author="", source_event_uuids=source_uuids,
        source_event_hints=source_hints,
        source_event_uuid=source_uuids[0] if source_uuids else "",
        review_state=misp_store.FIA_REVIEW_DRAFT,
        rejection_reason="", context_tags=[], linked_pir_uuid="",
    )
    return seed, source_events


@bp.route("/")
def review():
    state_filter = (request.args.get("state") or "").strip()
    tlp_filter = (request.args.get("tlp") or "").strip()
    audience_filter = (request.args.get("audience") or "").strip()
    sort = (request.args.get("sort") or "").strip()
    direction = (request.args.get("dir") or "asc").strip()
    all_fias = misp_store.list_fias()
    tests = misp_store.product_filters(review_state=state_filter, tlp=tlp_filter, audience=audience_filter)
    fias = sort_products(matching(all_fias, tests), sort, direction)
    # The queue can hold dozens of alerts, so the preview rows use the reference
    # URLs the FIA already has rather than resolving each one against MISP.
    reference_items_by_uuid = {
        f.uuid: flattened_references(
            list(getattr(f, "external_references", []) or []),
            source_event_urls_only(f),
        )
        for f in fias
    }
    return render_template(
        "flash_intel/review.html",
        fias=fias,
        rejected_count=sum(f.review_state == misp_store.FIA_REVIEW_REJECTED for f in all_fias),
        reference_items_by_uuid=reference_items_by_uuid,
        state_filter=state_filter,
        review_states=misp_store.FIA_REVIEW_STATES,
        state_counts=ordered_counts((f.review_state for f in matching(all_fias, tests, skip="review_state")),
                                    misp_store.FIA_REVIEW_STATES),
        tlp_filter=tlp_filter,
        audience_filter=audience_filter,
        tlp_choices=TLP_NAMES,
        audience_choices=STAKEHOLDER_ROLES,
        tlp_counts=tlp_counts(matching(all_fias, tests, skip="tlp")),
        audience_counts=misp_store.audience_counts(matching(all_fias, tests, skip="audience")),
        can_publish=misp_session.current_user_can_publish(),
        schedule_focus=getattr(_cfg, "ANALYSER_FLASH_INTEL", True),
        sort=sort,
        dir=direction,
    )


def _new_wizard(fia, events):
    return render_template("flash_intel/wizard.html", is_edit=False, source_events=events,
                           starter_templates=flash_intel_templates(),
                           **_wizard_context(fia, events))


def _raise_to_sources(data, events):
    """Never below the strictest of the source events MISP returns. The form
    keeps to it too, but sources can change after it was opened."""
    requested = data["tlp"]
    data["tlp"] = misp_store.strictest_tlp([requested, *map(source_tlp, events)])
    if data["tlp"] != requested:
        flash(f"The alert classification was set to TLP:{data['tlp'].upper()}.", "warning")


def _tlp_problem(fia, events):
    """Why the alert cannot be approved at its TLP, or "", as for a threat
    landscape report. A source event MISP does not return is left out."""
    floor = misp_store.strictest_tlp([fia.tlp, *map(source_tlp, events)])
    if floor == fia.tlp:
        return ""
    return (f"{fia.fia_id} is TLP:{fia.tlp.upper()}, but a source event is TLP:{floor.upper()}. "
            "Raise its TLP when editing the alert.")


@bp.route("/new", methods=["GET", "POST"])
def wizard_new():
    if request.method == "GET" or request.form.get("prefill_only") == "1":
        params = request.args if request.method == "GET" else request.form
        uuids, hints, _ = parse_source_tokens(params.getlist("source"))
        return _new_wizard(*_seed_from_sources(uuids, hints))

    data = _form_data(request.form)
    uuids, hints = data["source_event_uuids"], data["source_event_hints"]
    events = misp_store.fetch_source_events(uuids, hints, strict_source=bool(hints))
    _raise_to_sources(data, events)
    if set(uuids) - {event["uuid"] for event in events}:
        flash("Could not verify the TLP of every source event. Check the sources and try again.", "warning")
        return _new_wizard(data, events)
    if not data["title"]:
        flash("Title is required.", "warning")
        return _new_wizard(data, events)
    action = request.form.get("action", "save")
    data["review_state"] = (misp_store.FIA_REVIEW_PENDING
                            if action == "submit" else misp_store.FIA_REVIEW_DRAFT)
    try:
        uuid, fia_id = misp_store.create_fia(data)
    except Exception as exc:
        flash(f"Could not create FIA: {exc}", "warning")
        return _new_wizard(data, events)
    # A logging failure after creation must not offer to save the alert again.
    try:
        product_log.log_product_sources(uuids, "flash-intel", hints)
        audit.record("create", "fia", entity_id=uuid, entity_label=fia_id)
    except Exception:
        logger.exception("Could not log the creation of %s", fia_id)
        flash(f"{fia_id} was created, but its log may be incomplete.", "warning")
    flash(f"{fia_id} {'submitted for review' if action == 'submit' else 'saved as draft'}.", "success")
    return redirect(url_for("flash_intel.detail", id=uuid))


@bp.route("/<string:id>")
def detail(id):
    fia = misp_store.get_fia(id)
    if fia is None:
        return "FIA not found", 404
    feedback = misp_store.list_product_feedback(fia.uuid)
    recipients = misp_store.recipient_preview("Flash intel alert", fia.tlp, fia.audience)
    notify_status = audit.latest_notify_status("fia", id)
    source_events = product_source_events(fia)
    source_refs = source_event_references(fia, source_events)
    return render_template(
        "flash_intel/detail.html",
        fia=fia,
        source_events=source_events,
        feedback=feedback,
        recipients=recipients,
        notify_status=notify_status,
        reference_items=flattened_references(list(fia.external_references or []), source_refs),
        can_publish=misp_session.current_user_can_publish(),
        approval_problem=_tlp_problem(fia, source_events),
    )


@bp.route("/<string:id>/queue-for-tlr", methods=["POST"])
def queue_for_tlr(id):
    """Put the alert's source articles in the threat landscape queue.

    The events are the ones stored on the alert, not ids from the request, so
    one older than what Data collection holds is queued too.
    """
    fia = misp_store.get_fia(id)
    if fia is None:
        return jsonify({"ok": False, "error": "FIA not found"}), 404
    events = stored_source_pairs(fia)
    if not events:
        return jsonify({"ok": False, "error": "The alert has no source articles."}), 400
    return jsonify(data_collection.queue_events_for_tlr(
        events, collected_only=False, audit_type="fia", audit_id=id, audit_label=fia.fia_id))


@bp.route("/<string:id>/recipients")
def recipients_fragment(id):
    """Recipients preview for an alert, loaded by the review page button."""
    fia = misp_store.get_fia(id)
    if fia is None:
        return "FIA not found", 404
    return render_template(
        "_recipients_preview.html",
        product_label="Flash intel alert",
        recipients=misp_store.recipient_preview("Flash intel alert", fia.tlp, fia.audience),
        tlp_label=fia.tlp,
        audience_label=fia.audience,
    )


@bp.route("/<string:id>/edit", methods=["GET", "POST"])
def wizard_edit(id):
    fia = misp_store.get_fia(id)
    if fia is None:
        return "FIA not found", 404
    # The detail page offers no Edit once an alert is published, but the form
    # posts here all the same. Refused for everyone, publishers included: what
    # went out is what the recipients got, and a resend would otherwise deliver
    # a changed alert under the approval given to the original.
    if fia.review_state == misp_store.FIA_REVIEW_APPROVED:
        flash("Published alerts cannot be edited.", "warning")
        return redirect(url_for("flash_intel.detail", id=id))
    if request.method == "POST":
        data = _form_data(request.form, fia_id=fia.fia_id)
        source_hints = data.get("source_event_hints") or {}
        source_events = misp_store.fetch_source_events(
            data.get("source_event_uuids") or [], source_hints, strict_source=bool(source_hints)
        )
        _raise_to_sources(data, source_events)
        action = request.form.get("action", "save")
        if action == "publish" and not misp_session.current_user_can_publish():
            flash(misp_session.publish_denied_message("approve and publish"), "warning")
            action = "save"
        if action == "publish" and not data["audience"].strip():
            flash("A target audience is required before publishing. Select an audience first.", "warning")
            action = "save"
        if action == "submit":
            data["review_state"] = misp_store.FIA_REVIEW_PENDING
        elif action == "publish":
            data["review_state"] = misp_store.FIA_REVIEW_APPROVED
        else:
            data["review_state"] = fia.review_state or misp_store.FIA_REVIEW_DRAFT
        try:
            misp_store.update_fia(id, data)
            audit.record("update", "fia", entity_id=id, entity_label=fia.fia_id)
            if action == "publish":
                # publish_fia also publishes the MISP event, which updating the
                # review state alone does not. Delivery runs as a background job,
                # which writes its own notify audit entry when it finishes.
                in_misp = misp_store.publish_fia(id)
                audit.record_review("publish", "fia", id, fia.fia_id)
                flash(f"{fia.fia_id} published.", "success")
                if not in_misp:
                    flash(misp_store.MISP_NOT_PUBLISHED, "warning")
                try:
                    _start_flash_intel_delivery(fia.fia_id, id, "publish")
                    flash("Notifications are being sent in the background; the job badge reports the result.", "info")
                except Exception as exc:
                    logger.exception("%s was published, but its delivery did not start", fia.fia_id)
                    flash(f"Its delivery did not start: {exc}. Resend delivers it.", "warning")
            else:
                flash(f"{fia.fia_id} saved.", "success")
            return redirect(url_for("flash_intel.detail", id=id))
        except Exception as exc:
            flash(f"Could not update FIA: {exc}", "warning")
            return render_template("flash_intel/wizard.html", is_edit=True,
                                   source_events=source_events, **_wizard_context(data, source_events))
    source_uuids = list(getattr(fia, "source_event_uuids", []) or [])
    source_hints = dict(getattr(fia, "source_event_hints", {}) or {})
    source_events = misp_store.fetch_source_events(source_uuids, source_hints, strict_source=bool(source_hints))
    return render_template("flash_intel/wizard.html", is_edit=True,
                           source_events=source_events, **_wizard_context(fia, source_events))


@bp.route("/<string:id>/approve", methods=["POST"])
def approve(id):
    return_url = (url_for("flash_intel.review") if request.form.get("return_to") == "review"
                  else url_for("flash_intel.detail", id=id))
    fia = misp_store.get_fia(id)
    if fia is None:
        return "FIA not found", 404
    if fia.review_state == misp_store.FIA_REVIEW_APPROVED:
        return review_answer(return_url, [("warning", f"{fia.fia_id} is already published. Resend delivers it again.")])
    if not (fia.audience or "").strip():
        return review_answer(return_url, [("warning", "A target audience is required before publishing. "
                                                      "Edit the alert and select an audience first.")])
    if not misp_session.current_user_can_publish():
        return review_answer(return_url, [("warning", misp_session.publish_denied_message("approve and publish"))])
    problem = _tlp_problem(fia, product_source_events(fia))
    if problem:
        return review_answer(return_url, [("warning", problem)])
    try:
        in_misp = misp_store.publish_fia(id)
    except Exception as exc:
        return review_answer(return_url, [("warning", f"Could not publish FIA: {exc}")])
    messages = [("success", f"{fia.fia_id} approved and published.")]
    if not in_misp:
        messages.append(("warning", misp_store.MISP_NOT_PUBLISHED))
    audit.record_review("publish", "fia", id, fia.fia_id)
    # MISP has it published now: a delivery that does not start is a warning,
    # not a failed approval.
    try:
        _start_flash_intel_delivery(fia.fia_id, id, "publish")
        messages.append(("info", "Notifications are being sent in the background; the job badge reports the result."))
    except Exception as exc:
        logger.exception("%s was published, but its delivery did not start", fia.fia_id)
        messages.append(("warning", f"Its delivery did not start: {exc}. Resend delivers it."))
    return review_answer(return_url, messages, misp_store.FIA_REVIEW_APPROVED,
                         published=misp_store.published_today() if in_misp else "")


@bp.route("/<string:id>/reject", methods=["POST"])
def reject(id):
    return_url = (url_for("flash_intel.review") if request.form.get("return_to") == "review"
                  else url_for("flash_intel.detail", id=id))
    fia = misp_store.get_fia(id)
    if fia is None:
        return "FIA not found", 404
    # Rejecting a published alert would make it editable and deletable again.
    if fia.review_state == misp_store.FIA_REVIEW_APPROVED:
        return review_answer(return_url, [("warning", "Published alerts cannot be rejected.")])
    reason = request.form.get("reason", "").strip()
    try:
        misp_store.reject_fia(id, reason=reason)
    except Exception as exc:
        return review_answer(return_url, [("warning", f"Could not reject FIA: {exc}")])
    audit.record_review("reject", "fia", id, fia.fia_id)
    return review_answer(return_url, [("info", f"{fia.fia_id} rejected.")], misp_store.FIA_REVIEW_REJECTED)


@bp.route("/rejected/delete", methods=["POST"])
def delete_rejected():
    deleted = 0
    try:
        rejected = misp_store.list_fias(review_state=misp_store.FIA_REVIEW_REJECTED)
    except Exception as exc:
        flash(f"Could not list rejected alerts: {exc}", "warning")
        return redirect(url_for("flash_intel.review"))
    for fia in rejected:
        try:
            current = misp_store.get_fia(fia.uuid)
            if current is None or current.review_state != misp_store.FIA_REVIEW_REJECTED:
                continue
            misp_store.delete_fia(fia.uuid, expected_state=misp_store.FIA_REVIEW_REJECTED)
            deleted += 1
            audit.record("delete", "fia", entity_id=fia.uuid, entity_label=fia.fia_id)
        except Exception as exc:
            flash(f"Could not delete {fia.fia_id}: {exc}", "warning")
    flash(f"Deleted {deleted} rejected alert{'s' if deleted != 1 else ''}.",
          "success" if deleted else "info")
    return redirect(url_for("flash_intel.review"))


@bp.route("/selected", methods=["POST"])
def selected():
    """Approve and publish, reject or delete the alerts ticked on the list.

    Only drafts and alerts waiting for review, each read again as it is now:
    the list can be older than a change made in another tab.
    """
    action = request.form.get("action")
    if action not in ("approve", "reject", "delete"):
        return "Unknown action", 400
    if action == "approve" and not misp_session.current_user_can_publish():
        flash(misp_session.publish_denied_message("approve and publish"), "warning")
        return redirect(url_for("flash_intel.review"))
    done, delivering = [], False
    for id in request.form.getlist("ids"):
        fia = misp_store.get_fia(id)
        if fia is None or fia.review_state not in (misp_store.FIA_REVIEW_DRAFT, misp_store.FIA_REVIEW_PENDING):
            continue
        try:
            if action == "approve":
                if not (fia.audience or "").strip():
                    flash(f"{fia.fia_id} has no target audience and was not published.", "warning")
                    continue
                problem = _tlp_problem(fia, product_source_events(fia))
                if problem:
                    flash(problem, "warning")
                    continue
                if not misp_store.publish_fia(id):
                    flash(f"{fia.fia_id}: {misp_store.MISP_NOT_PUBLISHED}", "warning")
                audit.record_review("publish", "fia", id, fia.fia_id)
                try:
                    _start_flash_intel_delivery(fia.fia_id, id, "publish")
                    delivering = True
                except Exception as exc:
                    logger.exception("%s was published, but its delivery did not start", fia.fia_id)
                    flash(f"{fia.fia_id} was published, but its delivery did not start: {exc}. "
                          "Resend delivers it.", "warning")
            elif action == "reject":
                misp_store.reject_fia(id)
                audit.record_review("reject", "fia", id, fia.fia_id)
            else:
                misp_store.delete_fia(id, expected_state=fia.review_state)
                audit.record("delete", "fia", entity_id=id, entity_label=fia.fia_id)
            done.append(fia.fia_id)
        except Exception as exc:
            flash(f"Could not {action} {fia.fia_id}: {exc}", "warning")
    verb = {"approve": "approved and published", "reject": "rejected", "delete": "deleted"}[action]
    if done:
        flash(f"{', '.join(done)} {verb}.", "success")
        if delivering:
            flash("Notifications are being sent in the background; the job badge reports the result.", "info")
    else:
        flash(f"Nothing was {verb}.", "info")
    return redirect(url_for("flash_intel.review"))


@bp.route("/<string:id>/delete", methods=["POST"])
def delete(id):
    fia = misp_store.get_fia(id)
    label = fia.fia_id if fia else id
    if fia and fia.review_state == misp_store.FIA_REVIEW_APPROVED:
        flash("Published alerts cannot be deleted.", "warning")
        return redirect(url_for("flash_intel.detail", id=id))
    try:
        misp_store.delete_fia(id)
        audit.record("delete", "fia", entity_id=id, entity_label=label)
        flash(f"{label} deleted.", "success")
    except Exception as exc:
        flash(f"Could not delete FIA: {exc}", "warning")
    return redirect(url_for("flash_intel.review"))


@bp.route("/<string:id>/resend", methods=["POST"])
def resend(id):
    fia = misp_store.get_fia(id)
    if fia is None:
        return "FIA not found", 404
    if request.form.get("next") == "detail":
        redirect_target = url_for("flash_intel.detail", id=id)
    else:
        redirect_target = url_for("flash_intel.review")
    if getattr(fia, "review_state", "") != misp_store.FIA_REVIEW_APPROVED:
        flash("Only published alerts can be resent.", "warning")
        return redirect(redirect_target)
    # A resend reaches the same recipients as publishing, so it takes the same right.
    if not misp_session.current_user_can_publish():
        flash(misp_session.publish_denied_message("resend"), "warning")
        return redirect(redirect_target)

    _start_flash_intel_delivery(fia.fia_id, id, "resend")
    flash(f"{fia.fia_id} resend started; the job badge reports the result.", "info")
    return redirect(redirect_target)


@bp.route("/<string:id>/feedback", methods=["POST"])
def add_feedback(id):
    fia = misp_store.get_fia(id)
    if fia is None:
        return "FIA not found", 404
    author = request.form.get("author", "").strip()
    rating = request.form.get("rating", "").strip()
    comment = request.form.get("comment", "").strip()
    try:
        in_misp = misp_store.add_product_feedback(fia.uuid, author, rating, comment,
                                                    published=fia.published)
        audit.record("create", "fia_feedback", entity_id=id, entity_label=fia.fia_id)
        flash("Feedback recorded.", "success")
        if not in_misp:
            flash(misp_store.MISP_NOT_PUBLISHED, "warning")
    except Exception as exc:
        logger.warning("add_feedback FIA %s failed: %s", id, exc)
        flash(f"Could not record feedback: {exc}", "warning")
    return redirect(url_for("flash_intel.detail", id=id))


@bp.route("/<string:id>/attachments", methods=["POST"])
def attachment_add(id):
    fia = misp_store.get_fia(id)
    if fia is None:
        return "FIA not found", 404
    if fia.review_state == misp_store.FIA_REVIEW_APPROVED:
        flash("Published alerts cannot be changed.", "warning")
        return redirect(url_for("flash_intel.detail", id=id))
    f = request.files.get("attachment")
    if not f or not f.filename:
        flash("No file selected.", "warning")
        return redirect(url_for("flash_intel.detail", id=id))
    try:
        misp_store.add_fia_attachment(id, f.filename, f.read(), f.mimetype or "")
        audit.record("attach", "fia", entity_id=id, entity_label=fia.fia_id,
                     details=f.filename)
        flash(f"Attachment '{f.filename}' added.", "success")
    except Exception as exc:
        logger.warning("attachment_add FIA %s failed: %s", id, exc)
        flash(f"Could not add attachment: {exc}", "warning")
    return redirect(url_for("flash_intel.detail", id=id))


@bp.route("/<string:id>/attachments/<string:attr_uuid>/delete", methods=["POST"])
def attachment_delete(id, attr_uuid):
    fia = misp_store.get_fia(id)
    if fia is None:
        return "FIA not found", 404
    if fia.review_state == misp_store.FIA_REVIEW_APPROVED:
        flash("Published alerts cannot be changed.", "warning")
        return redirect(url_for("flash_intel.detail", id=id))
    if not any(a.uuid == attr_uuid for a in fia.attachments):
        return "Attachment not found", 404
    label = fia.fia_id
    try:
        misp_store.delete_fia_attachment(attr_uuid)
        audit.record("update", "fia", entity_id=id, entity_label=label,
                     details="attachment deleted")
        flash("Attachment deleted.", "success")
    except Exception as exc:
        logger.warning("attachment_delete FIA %s failed: %s", id, exc)
        flash(f"Could not delete attachment: {exc}", "warning")
    return redirect(url_for("flash_intel.detail", id=id))


@bp.route("/<string:id>/attachments/<string:attr_uuid>/download")
def attachment_download(id, attr_uuid):
    fia = misp_store.get_fia(id)
    if fia is None or not any(a.uuid == attr_uuid for a in fia.attachments):
        return "Attachment not found", 404
    try:
        content, filename, content_type = misp_store.get_fia_attachment_content(attr_uuid)
        return Response(
            content,
            headers={"Content-Disposition": f"attachment; filename*=UTF-8''{quote(filename)}"},
            mimetype=content_type or "application/octet-stream",
        )
    except Exception as exc:
        logger.warning("attachment_download FIA %s failed: %s", id, exc)
        flash(f"Download failed: {exc}", "warning")
        return redirect(url_for("flash_intel.detail", id=id))


@bp.route("/<string:id>/pdf")
def pdf(id):
    fia = misp_store.get_fia(id)
    if fia is None:
        return "FIA not found", 404
    html = render_template(
        "flash_intel/pdf.html",
        fia=fia,
        css_url=branding.pdf_css_url(),
        brand=branding.brand(),
        reference_items=flattened_references(list(fia.external_references or []),
                                             source_event_references(fia)),
        summary_html=md_to_html(fia.summary or ""),
        action_required_html=md_to_html(fia.action_required or ""),
        what_happened_html=md_to_html(markdown_list(fia.what_happened)),
    )
    try:
        pdf_bytes = branding.render_pdf(html)
    except Exception as exc:
        logger.warning("pdf: weasyprint failed for %s: %s", id, exc)
        return "The PDF could not be made.", 500
    filename = f"{fia.fia_id}.pdf"
    return Response(
        pdf_bytes,
        mimetype="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


def _deliver_flash_intel(uuid, preview_url, reason):
    """Build the closure that sends an alert to its channels and Flowintel.

    Everything here runs on the job thread, so it re-reads the alert rather than
    closing over one fetched in the request. `preview_url` is the exception: it
    needs the request to know the app's external address.
    """
    def deliver(log):
        from notifier import dispatcher
        from core import flowintel_client

        fia = misp_store.get_fia(uuid)
        if fia is None:
            return False, "the alert could not be loaded"

        stakeholders = misp_store.eligible_recipients("Flash intel alert", fia.tlp, fia.audience)
        content = misp_store.render_fia_markdown(fia, fia.fia_id, include_source_links=True,
                                                 preview_url=preview_url)
        log(f"{reason}: {len(stakeholders)} eligible recipient(s).")

        # Downloaded once for the whole delivery rather than per channel.
        attachments = misp_store.fia_attachment_files(fia.attachments)
        if attachments:
            log(f"{len(attachments)} attachment(s) sent with the e-mail.")

        ok, detail = notify_jobs.to_channels(
            lambda: dispatcher.send_flash_intel(fia, content, stakeholders, attachments), log)
        notify_jobs.to_flowintel(
            stakeholders, "Flash intel alert",
            lambda instance: flowintel_client.send_flash_intel_to_flowintel(
                instance, fia, content, preview_url=preview_url),
            log)
        return ok, detail

    return deliver


def _start_flash_intel_delivery(fia_id, uuid, reason):
    """Hand an alert's delivery to a background job."""
    return notify_jobs.start(
        "notify-fia",
        f"{fia_id} delivery",
        _deliver_flash_intel(uuid, url_for("flash_intel.detail", id=uuid, _external=True), reason),
        entity_type="fia",
        entity_id=uuid,
        entity_label=fia_id,
        user=misp_session.current_user_email(),
    )
