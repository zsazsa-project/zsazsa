"""Daily Threat Briefing routes.

Workflow: analyst opens the triage page (shows recent scraper events),
selects relevant stories, drafts a 5-line summary per story (optionally
with LLM assistance), then publishes the briefing.
"""

import json
import logging
from datetime import datetime, timezone

import config
from flask import Blueprint, Response, flash, jsonify, redirect, render_template, request, url_for
from webapp import (audit, branding, collection_cache, job_store, misp_session,
                    misp_store, notify_jobs, product_log)
from webapp.models import TLP_LEVELS
from webapp.utils import (TLP_NAMES, dedup_lower, mark_lead_labels, matching, md_to_html, ordered_counts,
                          review_answer, sort_products, tlp_counts)
from webapp.routes import data_collection
from webapp.routes.source_event_utils import parse_source_tokens, source_id_from_event_ref

logger = logging.getLogger(__name__)
bp = Blueprint("daily_briefing", __name__, url_prefix="/briefing")


def _scope_keys(values):
    """Scope values as a lowercase set, for comparing them across sources."""
    return {(v or "").strip().lower() for v in values} - {""}


def _render_briefing_form(
    *,
    stories,
    date: str,
    title: str,
    author: str,
    tlp: str,
    escalations: str,
    notes: str,
    detection_rules: str = "",
    mode: str,
    form_action: str,
    cancel_url: str,
    summary: str = "",
    summary_stale: bool = False,
    geographic_scope=None,
    sectors=None,
    threat_actors=None,
    mitre_attack_techniques=None,
    threat_types=None,
    technology=None,
    vendor=None,
    incident=None,
    campaign=None,
    created_at=None,
    starts_unsaved=False,
    briefing_uuid: str = "",
    opened: str = "",
    half_saved: bool = False,
    outdated_url: str = "",
):
    is_edit = mode == "edit"
    # A drafting job writing to this briefing, if one is. The form locks the
    # story boxes while it runs rather than let an analyst type into text the
    # job is about to replace.
    ai_job = job_store.in_flight_for(briefing_uuid, "briefing-draft")
    story_uuids = [
        (story.get("source_event_uuid") if isinstance(story, dict) else getattr(story, "source_event_uuid", ""))
        for story in stories
    ]
    # The cache also knows how many reports each source event has, which is what
    # the "MISP reports" button shows. A story seeded from triage brings its own
    # count; one loaded from a saved briefing has none until this fills it in.
    cached = {
        row["uuid"]: row
        for row in collection_cache.get_events_by_uuids([uuid for uuid in story_uuids if uuid])
    }
    for story in stories:
        if isinstance(story, dict):
            source_event_uuid = story.get("source_event_uuid", "")
            row = cached.get(source_event_uuid) or {}
            if not story.get("source_id"):
                story["source_id"] = row.get("source_id") or source_id_from_event_ref(story.get("source_url", ""))
            if story.get("report_count") is None:
                story["report_count"] = row.get("report_count")
        else:
            source_event_uuid = getattr(story, "source_event_uuid", "")
            row = cached.get(source_event_uuid) or {}
            if not getattr(story, "source_id", ""):
                setattr(story, "source_id", row.get("source_id") or source_id_from_event_ref(getattr(story, "source_url", "")))
            if getattr(story, "report_count", None) is None:
                setattr(story, "report_count", row.get("report_count"))
    gathered = misp_store.briefing_story_scope_values(stories)
    own_scope = {
        "geographic_scope": list(geographic_scope or []),
        "sectors": list(sectors or []),
        "threat_actors": list(threat_actors or []),
        "mitre_attack_techniques": list(mitre_attack_techniques or []),
    }
    # Which briefing-level values no story accounts for. Removing a story takes
    # the scope items it brought in with it, and these are what has to survive
    # that: they were picked for the briefing itself, not reused from a story.
    manual_scope = {
        field: sorted(_scope_keys(values) - _scope_keys(gathered[field]))
        for field, values in own_scope.items()
    }
    edit_title = f"Edit {title}" if title else f"Edit briefing {date or '(no date)'}"
    return render_template(
        "daily_briefing/form.html",
        stories=stories,
        briefing_uuid=briefing_uuid,
        ai_job=ai_job,
        briefing_date=date,
        briefing_title=title,
        briefing_author=author,
        briefing_tlp=tlp,
        tlp_levels=TLP_LEVELS,
        briefing_escalations=escalations,
        briefing_notes=notes,
        briefing_detection_rules=detection_rules,
        briefing_summary=summary,
        briefing_summary_stale=summary_stale,
        page_mode=mode,
        page_title_text=(edit_title if is_edit else "Compose daily briefing"),
        browser_title=(edit_title if is_edit else "Compose briefing"),
        form_action=form_action,
        save_label=("Save changes" if is_edit else "Save draft"),
        cancel_url=cancel_url,
        cancel_label=("Cancel" if is_edit else "Back to triage"),
        story_title_exclusions=(getattr(config, "DAILY_BRIEFING_TITLE_EXCLUSIONS", []) or []),
        threat_actor_types=(getattr(config, "THREAT_ACTOR_TYPES", []) or []),
        story_scope_summary=misp_store.briefing_scope_summary(stories),
        briefing_geographic_scope=dedup_lower(own_scope["geographic_scope"] + gathered["geographic_scope"]),
        briefing_sectors=dedup_lower(own_scope["sectors"] + gathered["sectors"]),
        briefing_threat_actors=dedup_lower(own_scope["threat_actors"] + gathered["threat_actors"]),
        briefing_mitre_attack_techniques=dedup_lower(own_scope["mitre_attack_techniques"] + gathered["mitre_attack_techniques"]),
        briefing_manual_scope=manual_scope,
        briefing_threat_types=threat_types or [],
        briefing_technology=technology or [],
        briefing_vendor=vendor or [],
        briefing_incident=incident or [],
        briefing_campaign=campaign or [],
        galaxy_countries=misp_store.galaxy_geography(),
        galaxy_sectors=misp_store.galaxy_sectors(),
        galaxy_threat_actors=misp_store.galaxy_threat_actors(),
        galaxy_mitre_attack=misp_store.galaxy_mitre_attack_patterns(),
        briefing_created_at=created_at,
        starts_unsaved=starts_unsaved,
        opened=opened,
        half_saved=half_saved,
        outdated_url=outdated_url,
    )



def _seed_story_from_event(ev_uuid, source_hint=""):
    """Build a story stub dict from a MISP event, for pre-loading into a briefing draft.

    Resolves the event from whichever MISP instance it actually lives on (the
    scraper, an external MISP_SERVERS instance, or the webapp MISP), trying the
    given source hint first. Scraper events carry an article URL that
    extract_source_url() picks out of their link attributes; events from any
    other source have no such article link (their URL-typed attributes are
    indicators, not "the source"), so the story links to the MISP event page
    itself instead.
    """
    ev, misp_client, source_id = misp_store.resolve_source_event(ev_uuid, source_hint)
    if ev is None:
        return None
    source_url = misp_store.extract_source_url(ev) if source_id == "scraper" else ""
    if not source_url:
        base_url = (getattr(misp_client, "root_url", "") or "").rstrip("/")
        if base_url:
            source_url = f"{base_url}/events/view/{ev.uuid}"
    story = {
        "title": ev.info or "",
        "content": "",
        "source_url": source_url,
        "source_event_uuid": ev.uuid,
        "source_id": source_id,
        "ai_summary": collection_cache.ai_summary(misp_store.live_reports(ev)),
        "report_count": len(misp_store.live_reports(ev)),
        "source_tlp": misp_store.source_events_tlp([ev], "clear"),
    }
    story.update(misp_store.extract_story_context(ev))
    return story


def _tlp_with_stories(tlp, seeded):
    """``tlp``, raised to the strictest source event of the stories just added.
    The analyst can still lower it on the form, so say that it went up."""
    raised = misp_store.strictest_tlp([tlp] + [story["source_tlp"] for story in seeded])
    if raised != tlp:
        flash(f"The TLP of this briefing went up to TLP:{raised.upper()}, as a new story has "
              "a source event with that TLP.", "warning")
    return raised


# How many collection events one selection seeds onto a briefing at a time.
_MAX_SEEDED_STORIES = 8


def _seed_stories(selected_events):
    """Story stubs for the events selected on the collection page.

    An event that cannot be read is logged and skipped rather than losing the
    analyst the whole selection, and a selection past the cap says so instead
    of quietly arriving short.
    """
    selected_uuids, source_hints, _pairs = parse_source_tokens(selected_events)
    if len(selected_uuids) > _MAX_SEEDED_STORIES:
        flash(f"Only the first {_MAX_SEEDED_STORIES} selected events were loaded. "
              "Add the rest once these are saved.", "warning")
    stories = []
    unreadable = 0
    for ev_uuid in selected_uuids[:_MAX_SEEDED_STORIES]:
        try:
            story = _seed_story_from_event(ev_uuid, source_hints.get(ev_uuid, ""))
        except Exception as exc:
            logger.warning("Could not fetch event %s for briefing: %s", ev_uuid, exc)
            story = None
        if story:
            stories.append(story)
        else:
            unreadable += 1
    if unreadable:
        # The caller says what that meant for the briefing; this says why.
        flash(f"Could not read {unreadable} of the selected events from their MISP "
              "server. Check that server's connection settings.", "warning")
    return stories


def _parse_scope_field(form, key):
    """Read a story scope list out of a hidden form field.

    The field holds JSON, so a value containing a comma ("UNC3753 (also known
    as Luna Moth, Chatty Spider)") stays one value; the earlier comma-joined
    field tore it into two, and those fragments were what the next save wrote to
    MISP. A form rendered before the change still posts the comma-joined string,
    which is read the old way rather than lost.
    """
    raw = (form.get(key) or "").strip()
    if raw.startswith("["):
        try:
            return [str(v).strip() for v in json.loads(raw) if str(v).strip()]
        except ValueError:
            logger.warning("Briefing form field %s is not valid JSON; dropping it", key)
            return []
    return [v.strip() for v in raw.split(",") if v.strip()]


_BRIEFING_SCOPE = ("geographic_scope", "sectors", "threat_actors", "mitre_attack_techniques", "threat_types",
                   "technology", "vendor", "incident", "campaign")


def _parse_briefing_scope_from_form(form):
    """Extract briefing-level scope element fields from a POST form.

    Mirrors the PIR form's scope parsing: galaxy-backed multiselect fields
    (geographic_scope, sectors, threat_actors) are deduplicated case-insensitively,
    the rest are taken as-is from the submitted checkbox/tag-input values.
    """
    return {
        "geographic_scope": dedup_lower(form.getlist("geographic_scope")),
        "sectors": dedup_lower(form.getlist("sectors")),
        "threat_actors": dedup_lower(form.getlist("threat_actors")),
        "mitre_attack_techniques": form.getlist("mitre_attack_techniques"),
        "threat_types": form.getlist("threat_types"),
        "technology": form.getlist("technology"),
        "vendor": form.getlist("vendor"),
        "incident": form.getlist("incident"),
        "campaign": form.getlist("campaign"),
    }


def _form_date(form, fallback):
    """The briefing date as YYYY-MM-DD. The form's date input only sends that, and
    the date ends up in page markup, so anything else falls back."""
    parsed = misp_store._parse_date(form.get("date", "").strip())
    return parsed.isoformat() if parsed else fallback


# How a story's text came to be, as the compose form reports it. Anything else
# posted under that name is read as hand-written.
_STORY_ORIGINS = ("ai", "ai-edited")


def _parse_stories_from_form(form):
    """Extract story dicts from a POST form with indexed story fields. An empty
    one is left out, and does not hide the ones after it."""
    stories = []
    i = 0
    while f"story_{i + 1}_title" in form or f"story_{i + 1}_source_event_uuid" in form:
        i += 1
        title = form.get(f"story_{i}_title", "").strip()
        if not any(form.get(f"story_{i}_{field}", "").strip() for field in ("title", "source_event_uuid", "content")):
            continue
        drafted_by = form.get(f"story_{i}_drafted_by", "").strip()
        cti_eval_raw = form.get(f"story_{i}_cti_evaluation", "").strip()
        try:
            cti_evaluation = json.loads(cti_eval_raw) if cti_eval_raw else {}
        except ValueError:
            logger.warning("Briefing story %d has an unreadable CTI evaluation; dropping it", i)
            cti_evaluation = {}
        stories.append({
            "title": title,
            "content": form.get(f"story_{i}_content", "").strip(),
            "source_url": form.get(f"story_{i}_source_url", "").strip(),
            "source_event_uuid": form.get(f"story_{i}_source_event_uuid", "").strip(),
            "source_id": form.get(f"story_{i}_source_id", "").strip(),
            "geographic_scope": _parse_scope_field(form, f"story_{i}_geographic_scope"),
            "sectors": _parse_scope_field(form, f"story_{i}_sectors"),
            "threat_actors": _parse_scope_field(form, f"story_{i}_threat_actors"),
            "techniques": _parse_scope_field(form, f"story_{i}_techniques"),
            "vendor": _parse_scope_field(form, f"story_{i}_vendor"),
            "source_reliability": form.get(f"story_{i}_source_reliability", "").strip(),
            "information_credibility": form.get(f"story_{i}_information_credibility", "").strip(),
            "cti_evaluation": cti_evaluation,
            "threat_actor_types": [v.strip() for v in form.getlist(f"story_{i}_threat_actor_types") if v.strip()],
            "drafted_by": drafted_by if drafted_by in _STORY_ORIGINS else "",
            "correlation": form.get(f"story_{i}_correlation", "").strip(),
        })
    return stories


def _start_briefing_delivery(uuid, date_label, preview_url, reason):
    """Hand a briefing's delivery to a background job.

    The briefing is re-read on the job thread; only the preview URL and the
    analyst's identity have to be resolved while the request is still alive.
    """
    def deliver(log):
        from notifier import dispatcher

        briefing = misp_store.get_briefing(uuid)
        if briefing is None:
            return False, "the briefing could not be loaded"
        stakeholders = misp_store.stakeholders_cleared_for("Daily threat briefing", briefing.tlp)
        markdown = misp_store.render_briefing_markdown(briefing, preview_url=preview_url)
        log(f"{reason}: {len(stakeholders)} eligible recipient(s).")
        summary = dispatcher.send_daily_briefing(briefing, markdown, stakeholders,
                                                 preview_url=preview_url)
        ok, detail = dispatcher.delivery_outcome(summary)
        log(f"Channels: {detail}.")
        return ok, detail

    return notify_jobs.start(
        "notify-briefing",
        f"Daily briefing {date_label} delivery",
        deliver,
        entity_type="daily-briefing",
        entity_id=uuid,
        entity_label=f"Daily briefing {date_label}",
        user=misp_session.current_user_email(),
    )


@bp.route("/")
def list_briefings():
    state_filter = (request.args.get("state") or "").strip()
    tlp_filter = (request.args.get("tlp") or "").strip()
    sort = (request.args.get("sort") or "").strip()
    direction = (request.args.get("dir") or "asc").strip()
    all_briefings = misp_store.list_briefings()
    tests = misp_store.product_filters(review_state=state_filter, tlp=tlp_filter)
    briefings = sort_products(matching(all_briefings, tests), sort, direction)
    return render_template(
        "daily_briefing/list.html",
        briefings=briefings,
        rejected_count=sum(b.review_state == misp_store.BRIEFING_REVIEW_REJECTED for b in all_briefings),
        ai_jobs=job_store.by_entity("briefing-draft"),
        scope_summaries={b.uuid: misp_store.briefing_combined_scope_summary(b) for b in briefings},
        state_filter=state_filter,
        tlp_filter=tlp_filter,
        review_states=misp_store.BRIEFING_REVIEW_STATES,
        tlp_choices=TLP_NAMES,
        state_counts=ordered_counts((b.review_state for b in matching(all_briefings, tests, skip="review_state")),
                                    misp_store.BRIEFING_REVIEW_STATES),
        tlp_counts=tlp_counts(matching(all_briefings, tests, skip="tlp")),
        can_publish=misp_session.current_user_can_publish(),
        briefing_hour=(getattr(config, "ANALYSER_DAILY_BRIEFING_HOUR", 21)
                       if getattr(config, "ANALYSER_DAILY_BRIEFING", False) else None),
        sort=sort,
        dir=direction,
    )


@bp.route("/<string:id>/recipients")
def recipients_fragment(id):
    briefing = misp_store.get_briefing(id)
    if briefing is None:
        return "Briefing not found", 404
    return render_template(
        "daily_briefing/_recipients.html",
        briefing=briefing,
        recipients=misp_store.stakeholders_cleared_for("Daily threat briefing", briefing.tlp),
        blocked=misp_store.stakeholders_blocked_by_tlp("Daily threat briefing", briefing.tlp),
    )


@bp.route("/triage")
def triage():
    """Redirect to the collection page in briefing mode."""
    return redirect(url_for("data_collection.index", briefing_mode=1))


@bp.route("/compose", methods=["GET", "POST"])
def compose():
    """Build the briefing: one text area per selected story, with LLM draft buttons."""
    if request.method == "POST":
        # Submitted from the triage page: create a blank briefing shell with
        # selected events pre-loaded as story stubs, then redirect to edit.
        bdate = _form_date(request.form, datetime.now(timezone.utc).strftime("%Y-%m-%d"))
        btitle = request.form.get("title", "").strip()
        author = request.form.get("author", "").strip()
        stories = _seed_stories(request.form.getlist("selected_events"))

        return _render_briefing_form(
            stories=stories,
            date=bdate,
            title=btitle,
            author=author,
            tlp=_tlp_with_stories(request.form.get("tlp", "clear"), stories),
            escalations="",
            notes="",
            detection_rules="",
            mode="create",
            form_action=url_for("daily_briefing.save"),
            cancel_url=url_for("daily_briefing.triage"),
        )

    # GET: show empty compose form, optionally pre-seeded with one source event
    today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    stories = []
    seed_token = (request.args.get("source") or "").strip()
    if seed_token:
        seed_ref, _, seed_sid = seed_token.partition("|")
        seed_uuid = (seed_ref or "").strip()
        source_hint = seed_sid.strip() or source_id_from_event_ref(seed_ref)
        try:
            story = _seed_story_from_event(seed_uuid, source_hint)
            if story:
                stories = [story]
        except Exception as exc:
            logger.warning("Could not seed briefing from event %s: %s", seed_uuid, exc)
    return _render_briefing_form(
        stories=stories,
        date=today,
        title="",
        author="",
        tlp=_tlp_with_stories("clear", stories),
        escalations="",
        notes="",
        detection_rules="",
        mode="create",
        form_action=url_for("daily_briefing.save"),
        cancel_url=url_for("daily_briefing.triage"),
    )


# The compose form's two AI buttons post under this name. Saving has to happen
# before the job starts, because the job writes to the stored briefing rather
# than to the page the analyst is looking at.
_AI_DRAFT_CHOICES = {"stories": False, "stories+summary": True}


def _start_ai_draft(uuid, label, choice):
    """Kick off the drafting job for a briefing that has just been saved.

    Returns True when a job is running for it, so the caller can send the
    analyst to the page that says so rather than to the read-only view.
    """
    from webapp.routes.api import start_briefing_draft_job

    if choice not in _AI_DRAFT_CHOICES:
        return False
    try:
        start_briefing_draft_job(uuid, label, _AI_DRAFT_CHOICES[choice],
                                 misp_session.current_user_email())
    except Exception as exc:
        # The briefing is saved by the time this runs, so a job that will not
        # start is a smaller problem than the caller's except telling the
        # analyst their briefing was lost.
        logger.exception("Could not start the drafting job for briefing %s", uuid)
        flash(f"The briefing was saved, but the AI could not be started: {exc}", "warning")
        return False
    flash("The AI is drafting this briefing. You can leave this page and come "
          "back to it, the stories are saved when it finishes.", "info")
    return True


@bp.route("/save", methods=["POST"])
def save():
    """Save the composed briefing draft to MISP."""
    stories = _parse_stories_from_form(request.form)
    data = {
        "date": _form_date(request.form, datetime.now(timezone.utc).strftime("%Y-%m-%d")),
        "title": request.form.get("title", "").strip(),
        "author": request.form.get("author", "").strip(),
        "tlp": request.form.get("tlp", "clear"),
        "escalations": request.form.get("escalations", "").strip(),
        "notes": request.form.get("notes", "").strip(),
        "detection_rules": request.form.get("detection_rules", "").strip(),
        "summary": request.form.get("summary", "").strip(),
        # The form tracks this while the analyst works: it knows a story was
        # deleted or rewritten after the summary was drafted, which nothing on
        # this side can tell from the posted values alone.
        "summary_stale": request.form.get("summary_stale") == "true",
        "review_state": misp_store.BRIEFING_REVIEW_DRAFT,
        "stories": stories,
        **_parse_briefing_scope_from_form(request.form),
    }
    if not stories:
        flash("Add at least one story before saving.", "warning")
        return redirect(url_for("daily_briefing.compose"))
    try:
        uuid = misp_store.create_briefing(data)
        product_log.log_product_sources([s.get("source_event_uuid") for s in stories], "daily-briefing",
                                        {s.get("source_event_uuid"): s.get("source_id") for s in stories})
        label = data["title"] or f"Daily briefing {data['date']}"
        audit.record("create", "daily-briefing", entity_id=uuid, entity_label=label)
        flash(f"{label} saved as draft.", "success")
        if _start_ai_draft(uuid, label, request.form.get("ai_draft", "")):
            return redirect(url_for("daily_briefing.edit", id=uuid))
        return redirect(url_for("daily_briefing.detail", id=uuid))
    except Exception as exc:
        logger.exception("Could not save briefing")
        flash(f"Could not save briefing: {exc}", "warning")
        return redirect(url_for("daily_briefing.compose"))


@bp.route("/<string:id>/source-events")
def source_events_fragment(id):
    """The stories' source events, read from MISP when the page asks for them:
    a briefing has many, too many to read on every view of its page."""
    briefing = misp_store.get_briefing(id)
    if briefing is None:
        return "Briefing not found", 404
    sources = misp_store._briefing_sources(briefing.stories)
    hints = {uuid: source_id for uuid, source_id in sources.items() if source_id}
    events = misp_store.fetch_source_events(list(sources), hints, strict_source=bool(hints))
    return render_template("_source_events.html", source_events=events, missing=len(sources) - len(events))


@bp.route("/<string:id>/queue-for-tlr", methods=["POST"])
def queue_for_tlr(id):
    """Put the stories' source articles in the threat landscape queue, or the
    one of the story named by {"uuid": ...}. Only articles saved on the
    briefing, so one older than Data collection holds is queued too."""
    briefing = misp_store.get_briefing(id)
    if briefing is None:
        return jsonify({"ok": False, "error": "Briefing not found"}), 404
    events = [(uuid, source_id or "scraper")
              for uuid, source_id in misp_store._briefing_sources(briefing.stories).items()]
    data = request.get_json(silent=True)
    wanted = str(data.get("uuid") or "").strip() if isinstance(data, dict) else ""
    if wanted:
        events = [event for event in events if event[0] == wanted]
        if not events:
            return jsonify({"ok": False, "error": "That story's article is not saved in the briefing. Save it first."}), 400
    if not events:
        return jsonify({"ok": False, "error": "The briefing has no source articles."}), 400
    return jsonify(data_collection.queue_events_for_tlr(
        events, collected_only=False, audit_type="daily-briefing", audit_id=id,
        audit_label=briefing.title or f"Daily briefing {briefing.date}"))


@bp.route("/<string:id>")
def detail(id):
    briefing = misp_store.get_briefing(id)
    if briefing is None:
        return "Briefing not found", 404
    feedback = misp_store.list_product_feedback(briefing.uuid)
    recipients = misp_store.stakeholders_cleared_for("Daily threat briefing", briefing.tlp)
    notify_status = audit.latest_notify_status("daily-briefing", id)

    # Enrich story source-event references with cache metadata (date, org, title)
    source_uuids = [
        getattr(s, "source_event_uuid", "")
        for s in briefing.stories
        if getattr(s, "source_event_uuid", "")
    ]
    source_meta = {ev["uuid"]: ev for ev in collection_cache.get_events_by_uuids(source_uuids)}

    return render_template(
        "daily_briefing/detail.html",
        briefing=briefing,
        ai_job=job_store.by_entity("briefing-draft").get(briefing.uuid),
        feedback=feedback,
        recipients=recipients,
        blocked=misp_store.stakeholders_blocked_by_tlp("Daily threat briefing", briefing.tlp),
        notify_status=notify_status,
        source_meta=source_meta,
        source_count=len(misp_store._briefing_sources(briefing.stories)),
        scope_summary=misp_store.briefing_combined_scope_summary(briefing),
        misp_webapp_url=config.MISP_WEBAPP_URL.rstrip("/"),
        can_publish=misp_session.current_user_can_publish(),
    )


# weasyprint has no JS engine to run marked.js like the HTML views do, so the
# summary and the stories are rendered to HTML server-side before going into the
# PDF, with their labels in bold as the pages and the mail show them.


@bp.route("/<string:id>/pdf")
def pdf(id):
    briefing = misp_store.get_briefing(id)
    if briefing is None:
        return "Briefing not found", 404
    for story in briefing.stories:
        story.html = mark_lead_labels(md_to_html(getattr(story, "content", "")))
    document_html = render_template(
        "daily_briefing/pdf.html",
        briefing=briefing,
        summary_html=mark_lead_labels(md_to_html(briefing.summary)),
        css_url=branding.pdf_css_url(),
        brand=branding.brand(),
        scope_summary=misp_store.briefing_combined_scope_summary(briefing),
    )
    pdf_bytes = branding.render_pdf(document_html)
    filename = f"briefing-{briefing.date or 'draft'}.pdf"
    return Response(pdf_bytes, mimetype="application/pdf",
                    headers={"Content-Disposition": f'attachment; filename="{filename}"'})


@bp.route("/<string:id>/feedback", methods=["POST"])
def add_feedback(id):
    briefing = misp_store.get_briefing(id)
    if briefing is None:
        return "Briefing not found", 404
    author = request.form.get("author", "").strip()
    rating = request.form.get("rating", "").strip()
    comment = request.form.get("comment", "").strip()
    try:
        in_misp = misp_store.add_product_feedback(briefing.uuid, author, rating, comment,
                                                    published=briefing.published)
        audit.record("create", "briefing_feedback", entity_id=id,
                     entity_label=f"Daily briefing {briefing.date}")
        flash("Feedback recorded.", "success")
        if not in_misp:
            flash(misp_store.MISP_NOT_PUBLISHED, "warning")
    except Exception as exc:
        logger.warning("add_feedback briefing %s failed: %s", id, exc)
        flash(f"Could not record feedback: {exc}", "warning")
    return redirect(url_for("daily_briefing.detail", id=id))


def _render_edit_form(briefing, values, opened, **extra):
    """The edit form of ``briefing`` with ``values``: what is stored, or what
    the analyst typed when that could not be saved. ``opened`` is the digest of
    the briefing the values were based on."""
    return _render_briefing_form(
        briefing_uuid=briefing.uuid,
        stories=values["stories"],
        date=values["date"],
        title=values["title"] or "",
        author=values["author"] or "",
        tlp=values["tlp"] or "clear",
        escalations=values["escalations"] or "",
        notes=values["notes"] or "",
        detection_rules=values["detection_rules"] or "",
        summary=values["summary"] or "",
        summary_stale=values["summary_stale"],
        mode="edit",
        form_action=url_for("daily_briefing.edit", id=briefing.uuid),
        cancel_url=url_for("daily_briefing.detail", id=briefing.uuid),
        **{field: values[field] for field in _BRIEFING_SCOPE},
        created_at=briefing.created_at,
        opened=opened,
        **extra,
    )


@bp.route("/<string:id>/edit", methods=["GET", "POST"])
def edit(id):
    briefing = misp_store.get_briefing(id)
    if briefing is None:
        return "Briefing not found", 404
    # As for alerts: refused for everyone, publishers included. A resend
    # delivers what is stored, so an edit after publishing would reach the
    # recipients under the approval given to the original.
    if briefing.review_state == misp_store.BRIEFING_REVIEW_PUBLISHED:
        flash("Published briefings cannot be edited.", "warning")
        return redirect(url_for("daily_briefing.detail", id=id))
    if request.method == "POST" and job_store.in_flight_for(id, "briefing-draft"):
        # The form locks itself while the job runs, but another tab can still
        # post it, and the job would then write its older copy over this save.
        flash("The AI is still drafting this briefing, so your changes were not saved. "
              "Make them again once it has finished.", "warning")
        return redirect(url_for("daily_briefing.edit", id=id))
    if request.method == "POST":
        stories = _parse_stories_from_form(request.form)
        data = {
            "date": _form_date(request.form, briefing.date),
            "title": request.form.get("title", briefing.title).strip(),
            "author": request.form.get("author", briefing.author).strip(),
            "tlp": request.form.get("tlp", briefing.tlp),
            "escalations": request.form.get("escalations", "").strip(),
            "notes": request.form.get("notes", "").strip(),
            "detection_rules": request.form.get("detection_rules", "").strip(),
            "summary": request.form.get("summary", "").strip(),
            "summary_stale": request.form.get("summary_stale") == "true",
            "review_state": briefing.review_state,
            "stories": stories,
            **_parse_briefing_scope_from_form(request.form),
        }
        opened, half_saved = request.form.get("opened", ""), request.form.get("half_saved") == "true"
        try:
            misp_store.update_briefing(id, data, expected_state=briefing.review_state, opened=opened)
            audit.record("update", "daily-briefing", entity_id=id,
                         entity_label=f"Daily briefing {data['date']}")
            flash("Briefing updated.", "success")
            if _start_ai_draft(id, f"Daily briefing {data['date']}",
                               request.form.get("ai_draft", "")):
                return redirect(url_for("daily_briefing.edit", id=id))
            return redirect(url_for("daily_briefing.detail", id=id))
        except misp_store.ProductChanged:
            return _render_edit_form(briefing, data, opened, starts_unsaved=True, half_saved=half_saved,
                                     outdated_url=url_for("daily_briefing.edit", id=id)), 409
        except Exception as exc:
            logger.exception("Could not update briefing %s", id)
            flash(f"Could not update briefing: {exc}", "warning")
            opened, half_saved = misp_store.digest_to_retry(
                opened, half_saved, briefing, misp_store.get_briefing, misp_store.briefing_digest)
            return _render_edit_form(briefing, data, opened, starts_unsaved=True, half_saved=half_saved)
    return _render_edit_form(briefing, vars(briefing), misp_store.briefing_digest(briefing))


@bp.route("/<string:id>/add-stories", methods=["POST"])
def add_stories(id):
    """Seed new stories from selected data-collection events onto an existing draft briefing.

    Renders the edit form pre-loaded with the existing stories plus the new
    stubs, so the analyst can review/draft them before saving.
    """
    briefing = misp_store.get_briefing(id)
    if briefing is None:
        return "Briefing not found", 404
    if briefing.review_state != misp_store.BRIEFING_REVIEW_DRAFT:
        flash("Only draft briefings can receive additional stories.", "warning")
        return redirect(url_for("daily_briefing.detail", id=id))

    new_stories = _seed_stories(request.form.getlist("selected_events"))
    if not new_stories:
        flash("No stories could be added from the selected events.", "warning")
        return redirect(url_for("daily_briefing.edit", id=id))

    return _render_briefing_form(
        stories=list(briefing.stories) + new_stories,
        date=briefing.date,
        title=briefing.title or "",
        author=briefing.author or "",
        tlp=_tlp_with_stories(briefing.tlp or "clear", new_stories),
        escalations=briefing.escalations or "",
        notes=briefing.notes or "",
        detection_rules=briefing.detection_rules or "",
        summary=briefing.summary or "",
        # The story set is changing right here, so a summary written for the
        # earlier one no longer covers the briefing.
        summary_stale=bool(briefing.summary),
        mode="edit",
        form_action=url_for("daily_briefing.edit", id=briefing.uuid),
        cancel_url=url_for("daily_briefing.detail", id=briefing.uuid),
        geographic_scope=briefing.geographic_scope,
        sectors=briefing.sectors,
        threat_actors=briefing.threat_actors,
        mitre_attack_techniques=briefing.mitre_attack_techniques,
        threat_types=briefing.threat_types,
        technology=briefing.technology,
        vendor=briefing.vendor,
        incident=briefing.incident,
        campaign=briefing.campaign,
        created_at=briefing.created_at,
        # The new stories exist in this page only until it is saved, which the
        # unsaved-changes warning cannot see for itself: they are there from the
        # first render, so nothing about the form has changed yet.
        starts_unsaved=True,
        opened=misp_store.briefing_digest(briefing),
    )


@bp.route("/<string:id>/publish", methods=["POST"])
def publish(id):
    return_url = (url_for("daily_briefing.list_briefings") if request.form.get("return_to") == "review"
                  else url_for("daily_briefing.detail", id=id))
    briefing = misp_store.get_briefing(id)
    if briefing is None:
        return "Briefing not found", 404
    if briefing.review_state == misp_store.BRIEFING_REVIEW_PUBLISHED:
        return review_answer(return_url, [("warning", f"Daily briefing {briefing.date} is already published. "
                                                      "Resend delivers it again.")])
    if briefing.review_state == misp_store.BRIEFING_REVIEW_REJECTED:
        return review_answer(return_url, [("warning", "Rejected briefings cannot be published.")])
    if not misp_session.current_user_can_publish():
        return review_answer(return_url, [("warning", misp_session.publish_denied_message())])
    try:
        in_misp = misp_store.publish_briefing(id)
    except Exception as exc:
        return review_answer(return_url, [("warning", f"Could not publish briefing: {exc}")])
    label = f"Daily briefing {briefing.date}"
    messages = [("success", f"{label} published.")]
    if not in_misp:
        messages.append(("warning", misp_store.MISP_NOT_PUBLISHED))
    audit.record_review("publish", "daily-briefing", id, label)
    # MISP has it published now: a delivery that does not start is a warning,
    # not a failed approval.
    try:
        _start_briefing_delivery(id, briefing.date,
                                 url_for("daily_briefing.detail", id=id, _external=True), "publish")
        messages.append(("info", "Notifications are being sent in the background; the job badge reports the result."))
    except Exception as exc:
        logger.exception("%s was published, but its delivery did not start", label)
        messages.append(("warning", f"Its delivery did not start: {exc}. Resend delivers it."))
    return review_answer(return_url, messages, misp_store.BRIEFING_REVIEW_PUBLISHED,
                         published=misp_store.published_today() if in_misp else "")


@bp.route("/<string:id>/resend", methods=["POST"])
def resend(id):
    briefing = misp_store.get_briefing(id)
    if briefing is None:
        return "Briefing not found", 404
    if request.form.get("next") == "detail":
        redirect_target = url_for("daily_briefing.detail", id=id)
    else:
        redirect_target = url_for("daily_briefing.list_briefings")
    if getattr(briefing, "review_state", None) != misp_store.BRIEFING_REVIEW_PUBLISHED:
        flash("Only published briefings can be resent.", "warning")
        return redirect(redirect_target)
    # A resend reaches the same recipients as publishing, so it takes the same right.
    if not misp_session.current_user_can_publish():
        flash(misp_session.publish_denied_message("resend"), "warning")
        return redirect(redirect_target)
    _start_briefing_delivery(id, briefing.date,
                             url_for("daily_briefing.detail", id=id, _external=True), "resend")
    flash(f"Briefing {briefing.date} resend started; the job badge reports the result.", "info")
    return redirect(redirect_target)


@bp.route("/<string:id>/reject", methods=["POST"])
def reject(id):
    return_url = (url_for("daily_briefing.list_briefings") if request.form.get("return_to") == "review"
                  else url_for("daily_briefing.detail", id=id))
    briefing = misp_store.get_briefing(id)
    if briefing is None:
        return "Briefing not found", 404
    if briefing.review_state == misp_store.BRIEFING_REVIEW_PUBLISHED:
        return review_answer(return_url, [("warning", "Published briefings cannot be rejected.")])
    try:
        misp_store.reject_briefing(id, reason=request.form.get("reason", "").strip())
    except Exception as exc:
        return review_answer(return_url, [("warning", f"Could not reject briefing: {exc}")])
    label = f"Daily briefing {briefing.date}"
    audit.record_review("reject", "daily-briefing", id, label)
    return review_answer(return_url, [("info", f"{label} rejected.")], misp_store.BRIEFING_REVIEW_REJECTED)


@bp.route("/rejected/delete", methods=["POST"])
def delete_rejected():
    deleted = 0
    try:
        rejected = [b for b in misp_store.list_briefings()
                    if b.review_state == misp_store.BRIEFING_REVIEW_REJECTED]
    except Exception as exc:
        flash(f"Could not list rejected briefings: {exc}", "warning")
        return redirect(url_for("daily_briefing.list_briefings"))
    for briefing in rejected:
        try:
            current = misp_store.get_briefing(briefing.uuid)
            if current is None or current.review_state != misp_store.BRIEFING_REVIEW_REJECTED:
                continue
            misp_store.delete_briefing(briefing.uuid, expected_state=misp_store.BRIEFING_REVIEW_REJECTED)
            deleted += 1
            audit.record("delete", "daily-briefing", entity_id=briefing.uuid,
                         entity_label=f"Daily briefing {briefing.date}")
        except Exception as exc:
            flash(f"Could not delete briefing {briefing.date}: {exc}", "warning")
    flash(f"Deleted {deleted} rejected briefing{'s' if deleted != 1 else ''}.",
          "success" if deleted else "info")
    return redirect(url_for("daily_briefing.list_briefings"))


@bp.route("/selected", methods=["POST"])
def selected():
    """Approve and publish, reject or delete the briefings ticked on the list.

    Only drafts, each read again as it is now: the list can be older than a
    change made in another tab.
    """
    action = request.form.get("action")
    if action not in ("approve", "reject", "delete"):
        return "Unknown action", 400
    if action == "approve" and not misp_session.current_user_can_publish():
        flash(misp_session.publish_denied_message("approve and publish"), "warning")
        return redirect(url_for("daily_briefing.list_briefings"))
    done, delivering = [], False
    for id in request.form.getlist("ids"):
        briefing = misp_store.get_briefing(id)
        if briefing is None or briefing.review_state != misp_store.BRIEFING_REVIEW_DRAFT:
            continue
        label = f"Daily briefing {briefing.date}"
        try:
            if action == "approve":
                if not misp_store.publish_briefing(id):
                    flash(f"{label}: {misp_store.MISP_NOT_PUBLISHED}", "warning")
                audit.record_review("publish", "daily-briefing", id, label)
                try:
                    _start_briefing_delivery(id, briefing.date,
                                             url_for("daily_briefing.detail", id=id, _external=True), "publish")
                    delivering = True
                except Exception as exc:
                    logger.exception("%s was published, but its delivery did not start", label)
                    flash(f"{label} was published, but its delivery did not start: {exc}. Resend delivers it.",
                          "warning")
            elif action == "reject":
                misp_store.reject_briefing(id)
                audit.record_review("reject", "daily-briefing", id, label)
            else:
                misp_store.delete_briefing(id, expected_state=misp_store.BRIEFING_REVIEW_DRAFT)
                audit.record("delete", "daily-briefing", entity_id=id, entity_label=label)
            done.append(briefing.date or id)
        except Exception as exc:
            flash(f"Could not {action} {label}: {exc}", "warning")
    verb = {"approve": "approved and published", "reject": "rejected", "delete": "deleted"}[action]
    if done:
        flash(f"Daily briefing{'s' if len(done) != 1 else ''} {', '.join(done)} {verb}.", "success")
        if delivering:
            flash("Notifications are being sent in the background; the job badge reports the result.", "info")
    else:
        flash(f"Nothing was {verb}.", "info")
    return redirect(url_for("daily_briefing.list_briefings"))


@bp.route("/<string:id>/delete", methods=["POST"])
def delete(id):
    briefing = misp_store.get_briefing(id)
    label = f"Daily briefing {briefing.date}" if briefing else id
    if briefing and getattr(briefing, "review_state", None) == misp_store.BRIEFING_REVIEW_PUBLISHED:
        flash(f"{label} is published and cannot be deleted.", "warning")
        return redirect(url_for("daily_briefing.list_briefings"))
    try:
        misp_store.delete_briefing(id)
        audit.record("delete", "daily-briefing", entity_id=id, entity_label=label)
        flash(f"{label} deleted.", "success")
    except Exception as exc:
        flash(f"Could not delete briefing: {exc}", "warning")
    return redirect(url_for("daily_briefing.list_briefings"))
