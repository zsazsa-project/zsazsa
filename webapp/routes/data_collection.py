"""Browse MISP collection events without opening MISP.

The list page reads from the local SQLite cache populated by
webapp.collection_cache (background worker). The detail page fetches
one event live - a single event fetch is fast; querying hundreds is not.
"""

import concurrent.futures
import copy
import datetime
import logging
import re
import threading
import time
import urllib.parse
from collections import Counter

import urllib3

from flask import Blueprint, flash, jsonify, redirect, render_template, request, url_for
from pymisp import MISPEvent, PyMISP

import config
from analyser import event_state, relevance, settings, tagger
from core import ai_connector, indicators, vuln_lookup
from core.db import log_pipeline_run_start, log_pipeline_run_end
from webapp import (analyser_pipeline, audit, collection_cache, job_store, matching as _matching,
                    misp_session, misp_store, newsletter_ingest, newsletter_parsers, scraper_queue, web_search)
from webapp.models import TLP_LEVELS
from webapp.rate_limit import rate_limited
from webapp.utils import json_body as _json_object, matching, ordered_counts, record_title, scraper_enabled

_UUID_RE = re.compile(
    r'^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$',
    re.IGNORECASE,
)
_TECH_RE = re.compile(r'\bT\d{4}(?:\.\d{3})?\b')

logger = logging.getLogger(__name__)
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

bp = Blueprint("data_collection", __name__, url_prefix="/collection")

_SCRAPER_SOURCE_ID = "scraper"

_THREAT_LEVELS = {1: "High", 2: "Medium", 3: "Low", 4: "Undefined"}
_ANALYSIS_STATES = {0: "Initial", 1: "Ongoing", 2: "Completed"}


def _sources() -> list[dict]:
    """The collection sources as the cache reads them, with the mailboxes and
    the web search that feed the scraper, which the page lists under it."""
    sources = collection_cache._build_sources()
    for s in sources:
        if s["kind"] == "scraper":
            s["imap_sources"] = misp_store.imap_source_labels()
            search = web_search.settings()
            s["web_search"] = search["WEB_SEARCH_ENABLED"] and not web_search.cannot_run(search)
    return sources


def _find_source(source_id: str) -> dict | None:
    for s in _sources():
        if s["id"] == source_id:
            return s
    return None


def _misp_response_errors(resp) -> str | None:
    if isinstance(resp, dict) and resp.get("errors"):
        return str(resp["errors"])
    if isinstance(resp, list):
        for item in resp:
            if isinstance(item, dict) and item.get("errors"):
                return str(item["errors"])
    return None


def _text_on(colour):
    """Black or white, whichever reads on a tag of this colour, as MISP picks it."""
    r, g, b = (int(colour[i:i + 2], 16) for i in (1, 3, 5))
    return "#000000" if (r * 299 + g * 587 + b * 114) / 1000 > 128 else "#ffffff"


def _extract_event_detail(event) -> dict:
    """Pull rich display fields from a fully-loaded MISPEvent object."""
    org_name = orgc_name = ""
    org_obj = getattr(event, "Org", None) or getattr(event, "org", None)
    orgc_obj = getattr(event, "Orgc", None) or getattr(event, "orgc", None)
    if org_obj:
        org_name = getattr(org_obj, "name", "") or ""
    if orgc_obj:
        orgc_name = getattr(orgc_obj, "name", "") or ""

    tags = []
    for t in getattr(event, "tags", []) or []:
        colour = getattr(t, "colour", "") or ""
        if not re.fullmatch(r"#[0-9a-fA-F]{6}", colour):
            colour = "#aaaaaa"
        tags.append({"name": t.name, "colour": colour, "text": _text_on(colour)})

    galaxies = []
    for g in getattr(event, "galaxies", []) or []:
        clusters = []
        for cl in getattr(g, "clusters", []) or []:
            clusters.append({
                "value": getattr(cl, "value", "") or "",
                "description": (getattr(cl, "description", "") or "")[:200],
            })
        if clusters:
            galaxies.append({"name": getattr(g, "name", "") or "", "clusters": clusters})

    attributes = []
    for a in getattr(event, "attributes", []) or []:
        attributes.append({
            "type": a.type,
            "category": getattr(a, "category", "") or "",
            "value": a.value,
            "comment": getattr(a, "comment", "") or "",
            "to_ids": bool(getattr(a, "to_ids", False)),
        })

    objects = []
    for obj in getattr(event, "objects", []) or []:
        obj_attrs = []
        for a in getattr(obj, "attributes", []) or []:
            obj_attrs.append({
                "relation": getattr(a, "object_relation", "") or "",
                "type": a.type,
                "value": a.value,
                "comment": getattr(a, "comment", "") or "",
            })
        objects.append({
            "name": getattr(obj, "name", "") or "",
            "meta_category": getattr(obj, "meta_category", "") or "",
            "comment": getattr(obj, "comment", "") or "",
            "attributes": obj_attrs,
        })

    return {
        "uuid": event.uuid,
        "id": event.id,
        "info": event.info,
        "date": str(event.date) if event.date else "",
        "org": org_name,
        "orgc": orgc_name,
        "tags": tags,
        "galaxies": galaxies,
        "attributes": attributes,
        "objects": objects,
        "threat_level": _THREAT_LEVELS.get(int(getattr(event, "threat_level_id", 4) or 4), "Undefined"),
        "analysis": _ANALYSIS_STATES.get(int(getattr(event, "analysis", 0) or 0), "Initial"),
        "attribute_count": int(getattr(event, "attribute_count", 0) or 0),
    }


def _cached_events(sources: list) -> list:
    """Every cached event of these sources, with its source's label and kind."""
    by_id = {s["id"]: s for s in sources}
    events = collection_cache.get_events(list(by_id), [], None)
    for ev in events:
        source = by_id.get(ev["source_id"], {})
        ev["source_label"] = source.get("label", ev["source_id"])
        ev["source_kind"] = source.get("kind", "misp")
    return events


def _briefing_excluded(events: list) -> tuple[set, set]:
    """The events the daily briefing analyser would drop on its title filter,
    and those of them nobody set aside yet, both by uuid."""
    patterns = analyser_pipeline.daily_briefing_title_exclusions()
    if not patterns:
        return set(), set()
    excluded = [ev for ev in events if analyser_pipeline.title_excluded(ev.get("info") or "", patterns)]
    return ({ev["uuid"] for ev in excluded},
            {ev["uuid"] for ev in excluded if not collection_cache.is_set_aside(ev.get("tags", []))})


def _hidden_tag_prefixes() -> list:
    # A threat report's story shows "From threat report" with its provider instead of these.
    return (getattr(config, "COLLECTION_TAG_HIDE_PREFIXES", []) or []) + [
        misp_store.REPORT_TAG_PREFIX, misp_store.REPORT_KIND_TAG_PREFIX, misp_store.PROVIDER_TAG_PREFIX]


def _page_context() -> dict:
    """What the page shows around the table: the filters, the sources and the
    state of the cache. The events come separately, from _rows_context."""
    sources = _sources()
    events = _cached_events(sources)

    cache_status = collection_cache.get_source_status()
    source_errors = {sid: st["error"] for sid, st in cache_status.items() if st.get("error")}
    last_fetch = max((st["last_fetch"] for st in cache_status.values() if st.get("last_fetch")), default=None)

    tags = {t for ev in events for t in ev["tags"] if t and t != config.SCRAPER_MARKER_TAG}

    org_map: dict[str, dict[str, str]] = {}
    for ev in events:
        org = (ev.get("orgc") or "").strip()
        if org:
            org_map.setdefault(org, {})[ev["source_id"]] = ev["source_label"]
    org_list = sorted(
        [{"name": k, "sources": v} for k, v in org_map.items()],
        key=lambda x: x["name"].lower(),
    )

    return dict(
        all_tags=sorted(tags, key=str.casefold),
        org_list=org_list,
        dismissed_tag=collection_cache.dismissed_tag(),
        sources=sources,
        has_manual_sources=any(s.get("kind") == "manual" for s in sources),
        source_errors=source_errors,
        cache_status=cache_status,
        cache_interval_s=collection_cache.interval_s(),
        cache_last_fetch_ts=last_fetch,
        tag_briefing=config.TAG_BRIEFING,
        tag_flash_intel=config.TAG_FLASH_INTEL,
        tag_vea=config.TAG_VEA,
        pending_reject_count=len(_briefing_excluded(events)[1]),
        collection_tag_hide_prefixes=_hidden_tag_prefixes(),
        scope_galaxy=misp_store.scope_galaxy_items(),
        draft_briefings=_draft_briefings(),
    )


# Shown as a badge of their own or not at all, so they are not among the tags of a row.
_META_TAG_PREFIXES = ("scraper:data-collection-source", "scraper:primary-data-collection-source",
                      "admiralty-scale:", "workflow:state", "retention")


def _rows_context() -> dict:
    """What the rows of the table show."""
    sources = _sources()
    events = _cached_events(sources)
    try:
        pirs, girs = _matching.get_requirements()
        req_matches = _matching.match_events(events, pirs, girs)
    except Exception as exc:
        logger.warning("PIR/GIR matching error: %s", exc)
        req_matches = {}
    hidden = _META_TAG_PREFIXES + tuple(_hidden_tag_prefixes())
    for ev in events:
        ev["req_matches"] = req_matches.get(ev["uuid"], [])
        ev["shown_tags"] = [t for t in ev["tags"] if t != config.SCRAPER_MARKER_TAG and not t.startswith(hidden)]
    excluded, pending_reject = _briefing_excluded(events)

    return dict(
        events=events,
        marker_tag=config.SCRAPER_MARKER_TAG,
        dismissed_tag=collection_cache.dismissed_tag(),
        flagged_uuids=collection_cache.get_flagged_uuids(),
        briefing_excluded_uuids=excluded,
        briefing_pending_reject_uuids=pending_reject,
        collection_tag_strip_prefixes=getattr(config, "COLLECTION_TAG_STRIP_PREFIXES", []) or [],
        extractions=collection_cache.get_extractions(),
        campaigns_by_event=collection_cache.get_campaigns_by_event(),
        events_being_summarised=_events_being_summarised(),
        summarisable_source_ids={s["id"] for s in sources if _may_summarise(s)},
        event_summary_source_ids={s["id"] for s in sources if _may_summarise_event(s)},
    )


def _events_being_summarised() -> dict:
    """{event uuid: job id} for the events an AI summary is still working on.

    The table holds back their actions until the job ends: a reject or a flag
    set meanwhile would be undone when the summary writes the event back. A
    job gone quiet for longer than a live one would is left out, so a summary
    whose process died does not lock its rows for good.
    """
    busy = {}
    for job in job_store.list_jobs():
        if (job.get("action") in ("summarise", "bulk-summarise")
                and job.get("status") in job_store.IN_FLIGHT and not job_store.stalled(job)):
            for uuid in job.get("events") or []:
                busy.setdefault(uuid, job["id"])
    return busy


def _draft_briefings():
    """Draft daily briefings, for the "add to existing briefing" picker."""
    try:
        return [b for b in misp_store.list_briefings() if b.review_state == misp_store.BRIEFING_REVIEW_DRAFT]
    except Exception as exc:
        logger.warning("Could not load draft briefings: %s", exc)
        return []


@bp.route("/")
def index():
    return render_template("data_collection/list.html", **_page_context())


@bp.route("/rows")
def rows():
    """The rows of the events table, which the page asks for once it is up.

    Sent with the page itself, a few thousand of them kept its filters dead for
    seconds and showed every event before the filters could hide any.
    """
    return render_template("data_collection/_list_rows.html", **_rows_context())


@bp.route("/refresh", methods=["POST"])
def refresh():
    """Wake the cache worker.

    A click is tracked as a job so the analyst can follow it from the top bar,
    and the id comes back with the reply the way every other job route answers,
    so the page can wait for the sweep instead of guessing how long it takes.
    The countdown's automatic refresh posts auto=1 and stays untracked: it fires
    on every open collection page and would bury the job list in routine runs.
    It asks /refreshed instead, with the time given here.
    """
    asked_at = time.time()
    job_id = ""
    if request.form.get("auto") != "1":
        job_id = job_store.create_job("collection-refresh", label="Refresh collection cache")["id"]

    if not collection_cache.trigger_refresh(job_id):
        if job_id:
            job_store.update_job(job_id, status="failed", error="Cache worker is not running",
                                 message="Cache worker is not running")
        return jsonify({"ok": False, "error": "Cache worker is not running"}), 503
    return jsonify({"ok": True, "message": "Refresh triggered", "job_id": job_id, "asked_at": asked_at})


@bp.route("/refreshed")
def refreshed():
    """Whether every source was fetched since a time that /refresh gave."""
    since = request.args.get("since", type=float)
    if since is None:
        return jsonify({"ok": False, "error": "since is not a time"}), 400
    status = collection_cache.get_source_status()
    return jsonify({"ok": True, "done": bool(status) and all(
        (st.get("last_fetch") or 0) > since for st in status.values())})


_PULL_TIMEOUT = 10  # seconds


def _resolve_pull_source(source_id: str):
    """Build source info from config only - no MISP network calls."""
    if source_id == _SCRAPER_SOURCE_ID:
        return {"id": source_id, "kind": "scraper"} if scraper_enabled() else None
    for s in getattr(config, "MISP_SERVERS", []) or []:
        if not s.get("enabled", True):
            continue
        sid = s.get("id") or s.get("label")
        if sid == source_id:
            return {
                "id": sid, "kind": "misp",
                "url": s.get("url"), "api_key": s.get("api_key"),
                "verify_tls": s.get("verify_tls", True),
            }
    return None


def _fetch_event_timed(misp, uuid, timeout):
    """Run get_event + get_event_reports in a thread with a hard wall-clock timeout."""
    def _work():
        event = misp.get_event(uuid, pythonify=True)
        if not event or isinstance(event, dict):
            return None, []
        try:
            reports = misp.get_event_reports(event.id, pythonify=True) or []
        except Exception as exc:
            logger.warning("pull: could not load reports for %s: %s", uuid, exc)
            reports = []
        return event, reports

    pool = concurrent.futures.ThreadPoolExecutor(max_workers=1)
    try:
        return pool.submit(_work).result(timeout=timeout)
    except concurrent.futures.TimeoutError as exc:
        raise TimeoutError(f"MISP did not respond within {timeout}s") from exc
    finally:
        # As a context manager the pool waits for the stalled worker on the way
        # out, which would undo the timeout.
        pool.shutdown(wait=False)


@bp.route("/pull", methods=["POST"])
@rate_limited("collection_pull", limit=30, window_s=60)
def pull():
    data, err = _json_object()
    if err:
        return err
    uuid = (data.get("uuid") or "").strip()
    source_id = (data.get("source_id") or "").strip()

    if not uuid:
        return jsonify({"ok": False, "error": "UUID is required"}), 400
    if not source_id:
        return jsonify({"ok": False, "error": "Source is required"}), 400
    if not _UUID_RE.match(uuid):
        return jsonify({"ok": False, "error": f"'{uuid}' is not a valid MISP UUID"}), 400

    src = _resolve_pull_source(source_id)
    if src is None:
        return jsonify({"ok": False, "error": "Unknown or unsupported source"}), 400

    logger.info("pull: requesting %s from source '%s'", uuid, source_id)

    if src["kind"] == "misp":
        if not src.get("api_key"):
            return jsonify({"ok": False, "error": "Source not configured (missing API key)"}), 502
        try:
            misp = PyMISP(src["url"], src["api_key"], src.get("verify_tls", True), False,
                          timeout=_PULL_TIMEOUT)
        except Exception as exc:
            logger.warning("pull: could not connect to %s: %s", source_id, exc)
            return jsonify({"ok": False, "error": "Could not connect to source."}), 502
    else:
        misp = misp_store._scraper_misp()

    try:
        event, reports = _fetch_event_timed(misp, uuid, _PULL_TIMEOUT)
    except TimeoutError as exc:
        logger.warning("pull: %s from %s: %s", uuid, source_id, exc)
        return jsonify({"ok": False, "error": str(exc)}), 504
    except Exception as exc:
        logger.warning("pull: %s from %s failed: %s", uuid, source_id, exc)
        return jsonify({"ok": False, "error": "Could not fetch event."}), 502

    # The scraper is often the same MISP zsazsa keeps its records in, and a
    # record in the cache could then be tagged and summarised from this page.
    if event is None or misp_store._is_own_record(t.name for t in event.tags):
        return jsonify({"ok": False, "error": "Event not found"}), 404

    row = collection_cache._extract_row(event, source_id)
    row["report_count"] = len(reports)
    row["report_indicator_count"] = collection_cache.report_indicator_count(reports)
    collection_cache.insert_event(row)

    audit.record(
        "pull", "misp-event",
        entity_id=uuid,
        entity_label=event.info or uuid,
        details=f"Manually pulled into cache from source '{source_id}'",
    )

    return jsonify({"ok": True, "message": f"Event '{event.info}' pulled into cache", "uuid": uuid})


def _event_with_reports(src, uuid):
    """One event of a source with its reports, as (event, reports, error).

    ``error`` is a (message, status) pair when the event cannot be shown. Through
    a manual source this reads zsazsa's own MISP, where the id could name any
    event, so only a manual entry is shown there.
    """
    misp, err_msg = _connect_source(src)
    if misp is None:
        return None, None, (err_msg, 502)
    try:
        event = misp.get_event(uuid, pythonify=True)
    except Exception as exc:
        logger.warning("MISP get_event %s failed: %s", uuid, exc)
        return None, None, ("Could not fetch event.", 502)
    if not event or isinstance(event, dict):
        return None, None, ("Event not found", 404)
    if src["kind"] == "manual" and not misp_store._event_has_tag(event, misp_store.TAG_MANUAL_ENTRY):
        return None, None, ("Event not found", 404)
    try:
        reports = misp.get_event_reports(event.id, pythonify=True) or []
    except Exception as exc:
        logger.warning("Could not load event reports for %s: %s", uuid, exc)
        reports = []
    report_views = [
        {
            "name": getattr(r, "name", "") or "Report",
            "content": getattr(r, "content", "") or "",
            "date": misp_store.report_date(r),
            "tags": [t.name for t in getattr(r, "tags", []) or []],
        }
        for r in reports
    ]
    return event, report_views, None


def _lookup_event(src, uuid):
    """What the indicator lookup on an event's page knows of the event: the
    lookup server it lives on, to start from, and whether the answer may be
    added to it as a report, as an AI summary may."""
    url = (src.get("url") or "").rstrip("/")
    return {"uuid": uuid, "source": src["id"], "writable": _may_summarise(src),
            "server": next((s["id"] for s in misp_store.lookup_servers() if s["url"] == url), ""),
            "reportUrl": url_for("data_collection.lookup_report", uuid=uuid)}


def _standing(tags):
    """Where an event stands, read from its tags: its TLP and workflow state,
    the product queues it is tagged for (zsazsa:product="<label>"), and the
    Admiralty reliability of its source."""
    names = [t["name"] for t in tags]

    def value(prefix):
        found = next((n for n in names if n.lower().startswith(prefix)), "")
        return found[len(prefix):].strip('"')

    queues = [n[len("zsazsa:product="):].strip('"') for n in names if n.startswith("zsazsa:product=")]
    return {
        "tlp": value("tlp:"),
        "workflow": value("workflow:state="),
        "queues": queues,
        "reliability": value("admiralty-scale:source-reliability=").upper(),
    }


@bp.route("/<string:uuid>")
def detail(uuid):
    source_id = request.args.get("source") or _SCRAPER_SOURCE_ID
    src = _find_source(source_id)
    event, reports, error = _event_with_reports(src, uuid)
    if error:
        return error
    detail = _extract_event_detail(event)
    article_url = misp_store.extract_source_url(event)
    return render_template(
        "data_collection/detail.html",
        event=detail,
        standing=_standing(detail["tags"]),
        article_url=article_url if article_url.startswith(("https://", "http://")) else "",
        reports=reports,
        misp_url=f"{src['url'].rstrip('/')}/events/view/{event.uuid}",
        source_label=src["label"],
        source_id=source_id,
        draft_briefings=_draft_briefings(),
        lookup_event=_lookup_event(src, event.uuid),
        extraction=_extraction(event.uuid, reports),
    )


def _extraction(uuid: str, reports) -> dict:
    """What the page says about extracting the event into a MISP event: its
    draft, the job reading it, or whether there is an article to read. The
    draft comes from the collection cache, which the sweep keeps in line with
    zsazsa's MISP, so a page does not search MISP for it."""
    from webapp import article_events

    job = article_events.running_job(uuid)
    found = {"job": job["id"] if job else "",
             "has_article": any(collection_cache.is_article(r["name"], r["content"]) for r in reports)}
    listed = collection_cache.get_extractions().get(uuid)
    if listed:
        found["draft"] = {"uuid": listed["draft"], "state": "pushed" if listed["pushed_to"] else "review",
                          "pushed_to": listed["pushed_to"]}
    return found


def _tag_event_scope(misp, event, context: dict) -> list:
    """Tag an event with the galaxy clusters its AI summary's MISP context names.

    `context` is what analyser_pipeline reads out of the summary. The analyser
    applies the same tags when it writes a summary itself, so an event's scope
    does not depend on who asked for the summary. Returns the tags applied.
    """
    scope = {
        'geographic_scope': context["geographies"],
        'sectors': context["sectors"],
        'threat_actors': context["threat_actors"],
    }
    techniques = context["attack_techniques"]
    if not (any(scope.values()) or techniques):
        return []

    existing = {t.name for t in getattr(event, 'tags', []) or []}
    tags_to_apply = misp_store._build_scope_tags(scope)
    # Resolve MITRE T-numbers to galaxy tag names
    if techniques:
        mitre_map = misp_store._galaxy_tag_map(misp_store.GALAXY_MITRE_ATTACK)
        for cluster_value, tag_name in mitre_map.items():
            m = _TECH_RE.search(cluster_value)
            if m and m.group(0) in techniques:
                tags_to_apply.append(tag_name)
    applied = []
    for tag_name in tags_to_apply:
        if tag_name and tag_name not in existing:
            try:
                misp.tag(event, tag_name)
                existing.add(tag_name)
                applied.append(tag_name)
            except Exception as exc:
                logger.warning("Could not apply tag '%s' to %s: %s", tag_name, event.uuid, exc)
    return applied


def _may_summarise(src: dict) -> bool:
    """True when zsazsa may write a summary back to this source's events.

    The summary is a MISP report on the event. The scraper MISP and the webapp
    MISP, which holds the manual entries, are zsazsa's own; another MISP server
    only when its "Allow adding reports to events" setting is on.
    """
    return src["kind"] in ("scraper", "manual") or bool(src.get("allow_reports"))


def _may_summarise_event(src: dict) -> bool:
    """True when the AI-connector MISP module may summarise this source's events.

    Offered on another MISP server that allows adding reports, while the module
    is enabled. The scraper and manual events are summarised from their report.
    """
    return (src["kind"] == "misp" and bool(src.get("allow_reports"))
            and bool(getattr(config, "AI_CONNECTOR_ENABLED", False)))


def _summarisable_sources() -> dict:
    """The sources we can summarise, by id.

    This reads the manual sources from MISP, so callers working through a batch
    resolve it once rather than per event.
    """
    return {s["id"]: s for s in _sources() if _may_summarise(s)}


_NOT_PUBLISHED_AGAIN = ", but it could not be published again. Publish it in MISP to keep it on this page."


def _publish_again(misp, event) -> bool:
    """Publish an event again, without the alert e-mail, after a summary was added.

    MISP unpublishes an event when a report is added to it, and only published
    events are read from another MISP server, so it would leave the collection
    page at the next refresh.
    """
    return misp_store.publish_event(misp, event.id, f"{event.uuid} again after its summary")


def _generate_ai_summary(misp, event, source_id, user="", kind="scraper"):
    """Generate an LLM summary of an event's article and save it back to MISP.

    Runs on a worker thread, so ``user`` is the analyst who asked for it, for
    the audit entry. On another MISP server (``kind`` "misp") only
    the report is added, for our organisation alone: the workflow state and
    the tags of the event belong to that server.
    Returns (ok, message_or_error, http_status).
    """
    uuid = event.uuid

    try:
        reports = misp.get_event_reports(event.id, pythonify=True) or []
    except Exception as exc:
        logger.warning("Could not load reports for %s: %s", uuid, exc)
        return False, "Could not load event reports", 502

    # As the analyser picks it: not a report zsazsa wrote, nor a deleted one.
    article = collection_cache.article_report(reports)
    if article is None:
        return False, "No report on this event has an article to summarise", 400
    report_content = article.content

    ev_tags = [t.name for t in getattr(event, "tags", []) or []]

    try:
        from analyser import llm
        summary = llm.summarise_report(report_content, event_info=event.info or "", tags=ev_tags)
    except Exception as exc:
        logger.warning("LLM summarise failed for %s: %s", uuid, exc)
        return False, "Failed to generate summary.", 502

    if not summary.strip():
        return False, "The model returned an empty summary. Check the LLM settings and the analyser log.", 502

    if summary.upper().startswith("QUALITY:"):
        return False, summary, 400

    try:
        misp_store.add_own_report(misp, event.id, event.info or uuid, summary,
                                  distribution=0 if kind == "misp" else 5)
    except Exception as exc:
        logger.warning("Could not add summary report to %s: %s", uuid, exc)
        return False, "Could not save summary to MISP.", 502

    collection_cache.mark_ai_summary(uuid, source_id)

    details = "LLM summary created from the article"
    message = "Summary created and added to MISP event"
    if kind == "misp":
        if not _publish_again(misp, event):
            details += "; the event could not be published again"
            message += _NOT_PUBLISHED_AGAIN
    else:
        applied_tags = []
        try:
            tagger.set_workflow_state(misp, event, "draft")
        except Exception as exc:
            logger.warning("Could not update workflow state for %s: %s", uuid, exc)

        try:
            context = analyser_pipeline.parse_misp_context(summary, analyser_pipeline.galaxy_names_with_commas())
            applied_tags = _tag_event_scope(misp, event, context)
        except Exception as exc:
            logger.warning("Could not apply scope tags to %s: %s", uuid, exc)
        if applied_tags:
            logger.info("Applied scope tags to %s: %s", uuid, applied_tags)
        tag_note = f"; tagged: {', '.join(applied_tags)}" if applied_tags else ""
        details += f"; workflow state updated to draft{tag_note}"

    # Refresh cache row so new tags/galaxies are immediately visible without a manual refresh
    _refresh_cached_event(
        uuid,
        source_id,
        misp,
        context="summarise",
        row_mutator=lambda row: row.__setitem__("has_ai_summary", True),
    )

    audit.record(
        "summarise", "misp-event",
        entity_id=uuid,
        entity_label=event.info or uuid,
        details=details,
        user=user,
    )

    return True, message, 200


def _generate_event_summary(misp, event, misp_json, source_id, user=""):
    """Have the AI-connector MISP module summarise the whole event, as a report of its own.

    ``misp_json`` is the event as MISP's JSON has it, which is what the module
    reads. Only for another MISP server that allows adding reports, so, as with a
    report summary there, the report is for our organisation alone, the event is
    published again and its tags are left alone.
    Returns (ok, message_or_error, http_status).
    """
    uuid = event.uuid
    # MISP's JSON keeps the deleted reports, and a summary zsazsa wrote is not
    # what the event says either.
    misp_json = {**misp_json, "EventReport": [
        r for r in misp_json.get("EventReport") or []
        if not r.get("deleted") and not collection_cache.is_own_report(r.get("name"))]}
    try:
        summary = ai_connector.summarise_event(ai_connector.settings(), misp_json)
    except ai_connector.ModuleError as exc:
        logger.warning("AI-connector event summary failed for %s: %s", uuid, exc)
        return False, f"The AI-connector module did not summarise the event. {exc}", 502

    try:
        misp_store.add_own_report(misp, event.id, event.info or uuid, summary, distribution=0,
                                  prefix=collection_cache.AI_EVENT_SUMMARY_PREFIX)
    except Exception as exc:
        logger.warning("Could not add event summary report to %s: %s", uuid, exc)
        return False, "Could not save the event summary to MISP.", 502

    details = "Event summary created by the AI-connector MISP module"
    message = "Event summary created and added to MISP event"
    if not _publish_again(misp, event):
        details += "; the event could not be published again"
        message += _NOT_PUBLISHED_AGAIN
    _refresh_cached_event(uuid, source_id, misp, context="event summary")
    audit.record("summarise-event", "misp-event", entity_id=uuid, entity_label=event.info or uuid,
                 details=details, user=user)
    return True, message, 200


# "report" summarises the article with zsazsa's own LLM, "event" has the
# AI-connector MISP module summarise the whole event, and "both" does the two.
_SUMMARY_MODES = ("report", "event", "both")


@bp.route("/<string:uuid>/summarise", methods=["POST"])
@rate_limited("collection_summarise", limit=15, window_s=60)
def summarise(uuid):
    """Start the LLM summary for one event, on a background thread like a batch.

    Returns JSON: {ok, job_id}. The row is refreshed once the job reports done.
    """
    data, err = _json_object()
    if err:
        return err
    source_id = data.get("source") or _SCRAPER_SOURCE_ID
    mode = data.get("mode") or "report"
    if mode not in _SUMMARY_MODES:
        return jsonify({"ok": False, "error": "Unknown kind of summary"}), 400
    src = _summarisable_sources().get(source_id)
    if src is None:
        return jsonify({"ok": False,
                        "error": "Summarisation is only available for scraper and manual events, and for "
                                 "MISP servers that allow adding reports"}), 400
    if mode != "report" and not _may_summarise_event(src):
        return jsonify({"ok": False,
                        "error": "An event summary needs a MISP server that allows adding reports, and the "
                                 "AI-connector MISP module enabled"}), 400

    job = job_store.create_job("summarise", label="AI summary")
    job_store.update_job(job["id"], events=[uuid])
    threading.Thread(
        target=_run_summarise_job,
        args=(job["id"], [{"uuid": uuid, "sourceId": source_id}], misp_session.current_user_email()),
        kwargs={"mode": mode},
        daemon=True, name=job_store.thread_name(job["id"]),
    ).start()
    return jsonify({"ok": True, "job_id": job["id"]})


@bp.route("/<string:uuid>/lookup-report", methods=["POST"])
@rate_limited("collection_lookup_report", limit=30, window_s=60)
def lookup_report(uuid):
    """Add what an indicator lookup found to the event as a report, for our
    organisation alone.

    POST JSON: {"source", "kind", "value", "server"} as the lookup was asked.
    The lookup runs again here, so the report holds what MISP answers rather
    than what the page sent. Offered where an AI summary may be added: the
    scraper, the manual entries, and another MISP server that allows adding
    reports, where the event is then published again.
    """
    data, err = _json_object()
    if err:
        return err
    source_id = data.get("source") or _SCRAPER_SOURCE_ID
    src = _find_source(source_id)
    if src is None or not _may_summarise(src):
        return jsonify({"ok": False, "error": "Reports can only be added to scraper and manual events, and on "
                                              "MISP servers that allow adding reports."}), 400
    if not _is_collected(uuid, source_id):
        return jsonify({"ok": False, "error": "Event not found"}), 404
    kind, server = data.get("kind"), data.get("server")
    value = indicators.parse(kind, data.get("value"))
    if value is None:
        return jsonify({"ok": False, "error": "That is not an indicator zsazsa looks up."}), 400
    if kind == "cve":
        info = vuln_lookup.lookup_cve(value)
        if info is None:
            return jsonify({"ok": False, "error": "Vulnerability-Lookup did not answer."}), 502
        where, content = "Vulnerability-Lookup", misp_store.cve_report_content(value, info)
    else:
        where = misp_store.lookup_server_label(server)
        if where is None:
            return jsonify({"ok": False, "error": "Unknown MISP server."}), 400
        try:
            rows, more, failures = misp_store.lookup_indicator(value, server)
        except RuntimeError as exc:
            return jsonify({"ok": False, "error": str(exc)}), 502
        content = misp_store.lookup_report_content(value, where, rows, more, failures)

    misp, why = _connect_source(src)
    if misp is None:
        return jsonify({"ok": False, "error": why}), 502
    try:
        event = misp.get_event(uuid, pythonify=True)
        if not event or isinstance(event, dict):
            return jsonify({"ok": False, "error": "Event not found"}), 404
        name = misp_store.add_own_report(misp, event.id, f"{value} on {where}", content, distribution=0,
                                         prefix=collection_cache.LOOKUP_REPORT_PREFIX)
    except Exception as exc:
        logger.warning("Could not add the lookup of %r to %s: %s", value, uuid, exc)
        return jsonify({"ok": False, "error": "Could not add the report to the MISP event."}), 502
    message = f'Added to this event as the report "{name}", for your organisation only.'
    if src["kind"] == "misp" and not _publish_again(misp, event):
        message += _NOT_PUBLISHED_AGAIN
    _refresh_cached_event(uuid, source_id, misp, context="lookup report")
    audit.record("add-lookup-report", "misp-event", entity_id=uuid, entity_label=event.info or uuid,
                 details=f"Lookup of {value} on {where}")
    # The page shows the report straight away, without a reload.
    today = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d")
    return jsonify({"ok": True, "message": message, "report": {"name": name, "content": content, "date": today}})


@bp.route("/<string:uuid>/preview")
def preview(uuid):
    source_id = request.args.get("source") or _SCRAPER_SOURCE_ID
    src = _find_source(source_id)
    event, reports, error = _event_with_reports(src, uuid)
    if error:
        message, status = error
        return jsonify({"ok": False, "error": message}), status
    misp_url = f"{src['url'].rstrip('/')}/events/view/{uuid}"
    extraction = _extraction(event.uuid, reports)
    if "draft" in extraction:
        extraction["review_url"] = url_for("article_events.review", uuid=extraction["draft"]["uuid"])
    return jsonify({
        "ok": True,
        "event": _extract_event_detail(event),
        "reports": reports,
        "misp_url": misp_url,
        "detail_url": misp_url,
        "source_label": src["label"],
        "lookup_event": _lookup_event(src, event.uuid),
        "extraction": extraction,
    })


@bp.route("/manual/new", methods=["GET", "POST"])
def manual_new():
    manual_sources = []
    try:
        manual_sources = [
            src.name.strip()
            for src in misp_store.list_collection_sources()
            if src.enabled and (src.name or "").strip()
        ]
    except Exception as exc:
        logger.warning("Could not load manual collection sources: %s", exc)

    if not manual_sources:
        flash("No enabled manual sources configured. Add them under Settings > Collection sources > Manual sources.", "warning")
        return redirect(url_for("data_collection.index"))

    if request.method == "POST":
        selected_source = (request.form.get("source", "") or "").strip()
        data = {
            "source": selected_source,
            "title": request.form.get("title", "").strip(),
            "date": request.form.get("date", "").strip() or str(datetime.date.today()),
            "tlp": request.form.get("tlp", "amber"),
            "source_reference": request.form.get("source_reference", "").strip(),
            "source_provider": request.form.get("source_provider", "").strip(),
            "source_reliability": request.form.get("source_reliability", "").strip(),
            "information_credibility": request.form.get("information_credibility", "").strip(),
            "summary": request.form.get("summary", "").strip(),
            "description": request.form.get("description", ""),
            "references": [u for u in request.form.getlist("reference") if u.strip()],
            "geographic_scope": request.form.getlist("geographic_scope"),
            "sectors": request.form.getlist("sectors"),
            "threat_types": request.form.getlist("threat_types"),
            "threat_actors": request.form.getlist("threat_actors"),
            "mitre_attack_techniques": request.form.getlist("mitre_attack_techniques"),
        }
        if selected_source not in manual_sources:
            flash("Please select a valid enabled manual source.", "warning")
        elif not data["title"]:
            flash("Title is required.", "warning")
        else:
            try:
                uuid = misp_store.create_manual_collection_event(data)
                _cache_manual_event(uuid, selected_source)
                audit.record("create", "manual-collection-event", entity_id=uuid, entity_label=data["title"])
                flash(f"Event '{data['title']}' created. You can add attachments below.", "success")
                # Saved while the AI summary was still being written: it goes
                # into the event when it is done. The event is saved by now, so
                # this must not make the save look failed.
                summary_job = request.form.get("summary_job", "").strip()
                if summary_job and not data["summary"]:
                    from webapp.routes.api import hand_summary_to_event
                    try:
                        if hand_summary_to_event(summary_job, uuid, selected_source, data["title"]):
                            flash("The AI summary goes into the event when it is done.", "info")
                    except Exception as exc:
                        logger.warning("Could not add the AI summary to manual event %s: %s", uuid, exc)
                        flash("The event was saved, but its AI summary could not be added.", "warning")
                return redirect(url_for("data_collection.manual_detail", uuid=uuid))
            except Exception:
                logger.exception("manual_new failed")
                audit.record("create", "manual-collection-event", entity_label=data["title"], details="failed")
                flash("Could not create event.", "warning")

    ctx = {
        "manual_sources": manual_sources,
        "today": str(datetime.date.today()),
        "tlp_levels": TLP_LEVELS,
        "reliabilities": misp_store.FIA_RELIABILITIES,
        "credibilities": misp_store.FIA_CREDIBILITIES,
        "galaxy_countries": misp_store.galaxy_geography(),
        "galaxy_sectors": misp_store.galaxy_sectors(),
        "galaxy_threat_actors": misp_store.galaxy_threat_actors(),
        "galaxy_mitre_attack": misp_store.galaxy_mitre_attack_patterns(),
    }
    return render_template("data_collection/manual_entry.html", **ctx)


def _number_articles(articles: list) -> list:
    """Each article with the index its form fields are named by and the site its
    address is on, which the review page shows and filters by. A newsletter that
    links through its own redirect names the publisher, as every address is on
    the same host."""
    for idx, article in enumerate(articles):
        article["idx"] = idx
        host = urllib.parse.urlsplit(article.get("primary_url") or "").hostname or ""
        article["site"] = article.get("source") or host.removeprefix("www.")
    return articles


def _group_by_section(articles: list) -> list:
    """Group articles into [(section, [articles])], preserving first-seen order."""
    groups = {}
    for article in articles:
        groups.setdefault(article.get("section") or "Uncategorised", []).append(article)
    return list(groups.items())


@bp.route("/newsletter/new", methods=["GET", "POST"])
def newsletter_new():
    """Paste a newsletter e-mail, then review and select articles to collect."""
    sources = newsletter_parsers.available_sources()

    if request.method == "POST" and (request.form.get("action") or "") == "push":
        return _newsletter_push((request.form.get("source") or "").strip())

    if request.method == "POST":
        source = (request.form.get("source") or "").strip()
        raw = request.form.get("raw", "")
        if source not in sources:
            flash("Please choose a newsletter to parse.", "warning")
        elif not raw.strip():
            flash("Paste the newsletter e-mail first.", "warning")
        else:
            try:
                parsed = newsletter_parsers.parse(source, raw)
            except Exception:
                logger.exception("newsletter parse failed for %s", source)
                flash("Could not parse this newsletter.", "warning")
            else:
                if not parsed["articles"]:
                    flash("No articles found in the pasted text.", "warning")
                else:
                    _number_articles(parsed["articles"])
                    return render_template(
                        "data_collection/newsletter_review.html",
                        source=source,
                        raw=raw,
                        report_title=parsed.get("report_title", ""),
                        tlp=parsed.get("tlp") or "",
                        articles=parsed["articles"],
                        sections=_group_by_section(parsed["articles"]),
                    )

    return render_template("data_collection/newsletter_new.html", sources=sources,
                           pending=misp_store.list_pending_newsletters())


# The queue arrives newest first. These are what the column headers offer on
# top of that; anything else leaves the order alone.
_PENDING_SORT_KEYS = {
    "title": lambda n: n["title"].lower(),
    "date": lambda n: n["date"],
}


# A mail's subject opens with the list it came through, "[IT-ISAC] Open Source
# News", which names the newsletter for one archived before the parser was tagged.
_LIST_LABEL = re.compile(r"^\[([^\]]+)\]\s*")
# What "Ignore those older than" on a newsletter's lane takes out of the queue.
_STALE_DAYS = 60
# How long a newsletter has waited, as the bar above the queue splits it. Its
# last part is what that button takes out.
_WAITING = (("under 30 days", 0, 30), ("30 to 60 days", 30, _STALE_DAYS + 1),
            ("over 60 days", _STALE_DAYS + 1, None))


def _waiting_days(date, today):
    try:
        return (today - datetime.date.fromisoformat(date)).days
    except ValueError:
        return None


def _pending_view(n, today):
    """A queue entry with its newsletter, its subject without the list name and
    the zsazsa marker, the month it came in and how many days it has waited."""
    title = record_title(n["info"])
    label = _LIST_LABEL.match(title)
    if label:
        title = title[label.end():]
    return {**n, "title": title or n["info"], "month": n["date"][:7],
            "newsletter": n.get("parser") or (label.group(1) if label else "Other newsletters"),
            "waiting": _waiting_days(n["date"], today)}


def _is_stale(n):
    return n["waiting"] is not None and n["waiting"] > _STALE_DAYS


def _waiting_bucket(days):
    return next((name for name, low, high in _WAITING
                 if days is not None and days >= low and (high is None or days < high)), "")


@bp.route("/newsletter/pending")
def newsletter_pending():
    """List newsletters archived by the IMAP collector that await manual review."""
    sort = (request.args.get("sort") or "").strip()
    direction = (request.args.get("dir") or "asc").strip()
    newsletter_filter = (request.args.get("newsletter") or "").strip()
    month_filter = (request.args.get("month") or "").strip()
    today = datetime.date.today()
    everything = [_pending_view(n, today) for n in misp_store.list_pending_newsletters()]
    tests = {}
    if newsletter_filter:
        tests["newsletter"] = lambda n: n["newsletter"] == newsletter_filter
    if month_filter:
        tests["month"] = lambda n: n["month"] == month_filter
    pending = matching(everything, tests)
    key = _PENDING_SORT_KEYS.get(sort)
    if key:
        pending.sort(key=key, reverse=(direction == "desc"))
    lanes = {}
    for n in pending:
        lanes.setdefault(n["newsletter"], []).append(n)
    return render_template(
        "data_collection/newsletter_pending.html",
        pending=pending, total=len(everything), sort=sort, dir=direction,
        lanes=sorted(lanes.items(), key=lambda lane: -len(lane[1])),
        newsletter_filter=newsletter_filter, month_filter=month_filter,
        newsletters=sorted({n["newsletter"] for n in everything}),
        months=sorted({n["month"] for n in everything}, reverse=True),
        newsletter_counts=ordered_counts(n["newsletter"] for n in matching(everything, tests, skip="newsletter")),
        month_counts=sorted(Counter(n["month"] for n in matching(everything, tests, skip="month")).items(), reverse=True),
        waiting_counts=ordered_counts((_waiting_bucket(n["waiting"]) for n in pending if n["waiting"] is not None),
                                      [name for name, _low, _high in _WAITING]),
        stale_days=_STALE_DAYS,
        # From the whole queue, not the rows shown: the button takes every one.
        stale_counts=Counter(n["newsletter"] for n in everything if _is_stale(n)),
    )


@bp.route("/newsletter/pending/ignore-stale", methods=["POST"])
def newsletter_ignore_stale():
    """Drop the newsletters of one newsletter that have waited too long, collecting none of them."""
    newsletter = (request.form.get("newsletter") or "").strip()
    today = datetime.date.today()
    stale = [n for n in (_pending_view(n, today) for n in misp_store.list_pending_newsletters())
             if n["newsletter"] == newsletter and _is_stale(n)]
    if not stale:
        flash(f"No {newsletter or 'such'} newsletters have waited longer than {_STALE_DAYS} days.", "info")
        return redirect(url_for("data_collection.newsletter_pending"))
    ignored = 0
    for n in stale:
        try:
            misp_store.ignore_newsletter(n["uuid"])
        except Exception:
            logger.exception("could not ignore newsletter %s", n["uuid"])
            continue
        audit.record("ignore", "newsletter-import", entity_id=n["uuid"], entity_label=n["info"])
        ignored += 1
    if ignored < len(stale):
        flash(f"{ignored} of {len(stale)} {newsletter} newsletters were taken out of the queue; "
              "the others could not be, see the application log.", "warning")
    else:
        flash(f"{ignored} {newsletter} newsletter{'s' if ignored != 1 else ''} older than {_STALE_DAYS} days "
              "no longer waiting for review.", "info")
    return redirect(url_for("data_collection.newsletter_pending"))


@bp.route("/newsletter/pending/<string:uuid>/ignore", methods=["POST"])
def newsletter_ignore(uuid):
    """Drop one newsletter from the review queue, collecting none of it."""
    # From MISP rather than from the form: the queue is read again on the way
    # back anyway, and an audit entry should not say whatever it was handed.
    label = next((n["info"] for n in misp_store.list_pending_newsletters()
                  if n["uuid"] == uuid), uuid)
    try:
        misp_store.ignore_newsletter(uuid)
    except Exception as exc:
        logger.exception("could not ignore newsletter %s", uuid)
        flash(f"Could not ignore {label}: {exc}", "warning")
    else:
        audit.record("ignore", "newsletter-import", entity_id=uuid, entity_label=label)
        flash(f"{label} is no longer waiting for review.", "info")
    return redirect(url_for("data_collection.newsletter_pending"))


def _refused_message(refused):
    return (f"{refused} link(s) were not sent: the scraper is only given public web "
            "addresses.")


@bp.route("/newsletter/pending/<string:uuid>", methods=["GET", "POST"])
def newsletter_review_pending(uuid):
    """Review one pending newsletter and push the selected articles."""
    item = misp_store.get_newsletter_for_review(uuid)
    if item is None:
        flash("Pending newsletter not found.", "warning")
        return redirect(url_for("data_collection.newsletter_pending"))
    feed = item["feed"]

    if request.method == "POST":
        articles = _selected_articles(feed)
        if not articles:
            flash("No articles were selected.", "warning")
            return redirect(url_for("data_collection.newsletter_review_pending", uuid=uuid))
        counts = newsletter_ingest.publish_articles(feed, articles)
        # As the collector does, a newsletter none of whose articles reached a
        # listening scraper stays in the queue to be sent again.
        reached = counts["published"] > counts["no_subscriber"]
        if reached:
            try:
                misp_store.finalize_newsletter(uuid, newsletter_ingest.public_urls(articles))
            except Exception:
                logger.exception("could not finalize newsletter %s", uuid)
        audit.record(
            "push", "newsletter-import", entity_id=uuid, entity_label=feed,
            details=f"reviewed selected={len(articles)} published={counts['published']} "
                    f"failed={counts['failed']} no_subscriber={counts['no_subscriber']} "
                    f"refused={counts['refused']}",
        )
        _flash_push(counts, "" if reached else " The newsletter stays in the queue.")
        return redirect(url_for("data_collection.newsletter_pending"))

    try:
        parsed = newsletter_parsers.parse(item["parser"], item["raw_email"])
    except Exception:
        logger.exception("could not parse pending newsletter %s (%s)", uuid, item["parser"])
        flash("Could not parse this newsletter.", "warning")
        return redirect(url_for("data_collection.newsletter_pending"))
    _number_articles(parsed["articles"])
    # Where it stands in the queue: when it came in, and the one after it.
    queue = [_pending_view(n, datetime.date.today()) for n in misp_store.list_pending_newsletters()]
    here = next((i for i, n in enumerate(queue) if n["uuid"] == uuid), None)
    return render_template(
        "data_collection/newsletter_review.html",
        queued=queue[here] if here is not None else None,
        next_waiting=queue[here + 1] if here is not None and here + 1 < len(queue) else None,
        misp_url=f"{config.MISP_WEBAPP_URL.rstrip('/')}/events/view/{uuid}",
        ignore_url=url_for("data_collection.newsletter_ignore", uuid=uuid),
        source=feed,
        raw=item["raw_email"],
        report_title=parsed.get("report_title", ""),
        tlp=parsed.get("tlp") or "",
        articles=parsed["articles"],
        sections=_group_by_section(parsed["articles"]),
        form_action=url_for("data_collection.newsletter_review_pending", uuid=uuid),
        back_url=url_for("data_collection.newsletter_pending"),
    )


def _selected_articles(source: str) -> list[dict]:
    """Collect the articles ticked on the review screen as ingest article dicts."""
    articles = []
    for idx in request.form.getlist("selected"):
        url = request.form.get(f"url-{idx}", "").strip()
        if not url:
            continue
        articles.append({
            "url": url,
            "title": request.form.get(f"title-{idx}", "").strip(),
            "section": request.form.get(f"section-{idx}", "").strip(),
            "priority": request.form.get(f"priority-{idx}", "").strip(),
        })
    return newsletter_ingest.follow_substack_redirects(articles)


def _newsletter_push(source: str):
    """Publish the selected articles to the misp-scraper Redis channel."""
    # The review page has the newsletter it was parsed with in a hidden
    # field, so check it again here rather than archive whatever was posted.
    if source not in newsletter_parsers.available_sources():
        flash("Please choose a newsletter to parse.", "warning")
        return redirect(url_for("data_collection.newsletter_new"))

    articles = _selected_articles(source)
    if not articles:
        flash("No articles were selected.", "warning")
        return redirect(url_for("data_collection.newsletter_new"))

    # Archive the newsletter itself (raw e-mail as a report), so it can always be
    # found back and correlates with the scraper events via the article URLs.
    stored = False
    try:
        misp_store.create_newsletter_event(
            source, request.form.get("raw", ""),
            report_title=request.form.get("report_title", ""),
            tlp=request.form.get("tlp", ""),
            parser=source,
            article_urls=newsletter_ingest.public_urls(articles),
        )
        stored = True
    except Exception:
        logger.exception("could not archive newsletter source event for %s", source)

    counts = newsletter_ingest.publish_articles(source, articles)
    audit.record(
        "push", "newsletter-import", entity_label=source,
        details=f"selected={len(articles)} published={counts['published']} failed={counts['failed']} "
                f"no_subscriber={counts['no_subscriber']} refused={counts['refused']} "
                f"archived={'yes' if stored else 'no'}",
    )
    _flash_push(counts, " The newsletter itself was archived in MISP." if stored else "")
    return redirect(url_for("data_collection.index"))


def _flash_push(counts, after=""):
    """Say what became of the articles sent to the scraper, ``after`` added."""
    published, failed, no_subscriber, refused = (
        counts["published"], counts["failed"], counts["no_subscriber"], counts["refused"])
    if published == 0 and refused and not failed:
        flash(_refused_message(refused) + after, "warning")
    elif published == 0:
        msg = (
            "Could not reach the scraper queue. Check the Redis settings under "
            "Collection sources > Manual sources pushing to scraper."
        )
        if refused:
            msg += " " + _refused_message(refused)
        flash(msg + after, "warning")
    elif no_subscriber == published:
        # Naming where we published is the difference between "the service is
        # down" and "the service is up, on another Redis", which look identical
        # from a PUBLISH that reached nobody.
        flash(
            f"Sent {published} article(s) to {scraper_queue.target()}, but no subscriber is "
            "listening, so the messages were dropped. Either the misp-scraper 'subscribe' "
            "service is not running, or it is subscribed to a different Redis or channel "
            "than the one above." + after,
            "warning",
        )
    else:
        msg = f"Sent {published} article(s) to the scraper queue."
        if failed:
            msg += f" {failed} could not be sent."
        if no_subscriber:
            msg += f" {no_subscriber} had no subscriber listening."
        if refused:
            msg += " " + _refused_message(refused)
        flash(msg + after, "success")


@bp.route("/manual/<string:uuid>")
def manual_detail(uuid):
    event = misp_store.get_manual_collection_event(uuid)
    if event is None:
        return "Event not found", 404
    misp_url = f"{config.MISP_WEBAPP_URL.rstrip('/')}/events/view/{uuid}"
    # The cache knows which manual source the entry is under; the event does not say.
    cached = collection_cache.get_events_by_uuids([uuid])
    src = _find_source(cached[0]["source_id"]) if cached else None
    return render_template("data_collection/manual_detail.html", event=event, misp_url=misp_url,
                           lookup_event=_lookup_event(src, uuid) if src else None, source_id=src["id"] if src else "",
                           extraction=_extraction(uuid, event["reports"]) if src else {})


@bp.route("/manual/<string:uuid>/attach", methods=["POST"])
def manual_attach(uuid):
    f = request.files.get("attachment")
    if not f or not f.filename:
        flash("No file selected.", "warning")
        return redirect(url_for("data_collection.manual_detail", uuid=uuid))
    try:
        file_bytes = f.read()
        misp_store.add_manual_collection_attachment(uuid, f.filename, file_bytes)
        audit.record("attach", "manual-collection-event", entity_id=uuid, entity_label=f.filename)
        flash(f"Attachment '{f.filename}' added.", "success")
    except Exception:
        logger.exception("manual_attach failed for %s", uuid)
        audit.record("attach", "manual-collection-event", entity_id=uuid, entity_label=f.filename, details="failed")
        flash("Could not add attachment.", "warning")
    return redirect(url_for("data_collection.manual_detail", uuid=uuid))


_CTI_EVAL_NAMESPACE = "cti-evaluation"
_CTI_EVAL_PREDICATES = [
    "overall-score", "relevance", "accuracy", "timeliness", "clarity",
    "specificity", "usefulness", "format-validity", "conversion-fidelity",
    "source-reliability", "evidence-strength", "confidence",
]


def _misp_for_source(source_id):
    """_connect_source() for the source with this id."""
    return _connect_source(_find_source(source_id))


def _connect_source(src):
    """(PyMISP, None) for a source from _sources(), or (None, why not)."""
    if src is None:
        return None, "Unknown source"
    if src["kind"] == "misp":
        if not src.get("api_key"):
            return None, "Source not configured (missing API key)"
        try:
            return PyMISP(src["url"], src["api_key"], src.get("verify_tls", True), False,
                          timeout=misp_store.HTTP_TIMEOUT), None
        except Exception as exc:
            logger.warning("Could not connect to source %s: %s", src["id"], exc)
            return None, "Could not connect to source"
    # Manual entries live on the webapp MISP, as _cache_manual_event() also has
    # it; the only kind left after that is the scraper, which is only among the
    # sources when it is configured.
    if src["kind"] == "manual":
        return misp_store._misp(), None
    return misp_store._scraper_misp(), None


def _is_collected(uuid: str, source_id: str) -> bool:
    """Whether the collection page lists this event under this source.

    The actions here write with the key of the source's MISP, which for a manual
    source is zsazsa's own: an id from the request could name a stakeholder, a
    product or another organisation's event there. The cache holds only what the
    sources collected, so an event has to be in it to be acted on.
    """
    return any(row["source_id"] == source_id for row in collection_cache.get_events_by_uuids([uuid]))


def _is_remote_source(source_id: str) -> bool:
    """True when the source is another MISP server, whose workflow states are
    not ours to change. Scraper and manual events live on our own MISP."""
    return (_find_source(source_id) or {}).get("kind") == "misp"


def _refresh_cached_event(uuid: str, source_id: str, misp, context: str = "", row_mutator=None) -> bool:
    """Refresh one event row in the local collection cache after a MISP write.

    Returns True when the row was written, so a caller that needs the event
    visible right away can fall back to a full refresh.
    """
    try:
        fresh = misp.get_event(uuid, pythonify=True)
        if fresh and not isinstance(fresh, dict):
            row = collection_cache._extract_row(fresh, source_id)
            if row_mutator is not None:
                row_mutator(row)
            collection_cache.insert_event(row)
            return True
    except Exception as exc:
        suffix = f" after {context}" if context else ""
        logger.warning("Could not refresh cache for %s%s: %s", uuid, suffix, exc)
    return False


def _cache_manual_event(uuid: str, source_name: str) -> None:
    """Show a just-created manual event on the collection page straight away.

    Never raises: the event is already in MISP by this point, so a cache write
    that fails must not make the entry look like it failed. Waking the worker is
    the fallback, which still beats waiting for the next sweep.
    """
    try:
        written = _refresh_cached_event(uuid, collection_cache.manual_source_id(source_name),
                                        misp_store._misp(), context="manual_new")
    except Exception as exc:
        logger.warning("Could not reach MISP to cache new manual event %s: %s", uuid, exc)
        written = False
    if not written:
        collection_cache.trigger_refresh()


@bp.route("/<string:uuid>/cti-tag", methods=["POST"])
def cti_tag(uuid):
    """Add or remove a cti-evaluation taxonomy tag on a MISP event.

    POST JSON: {"source": "...", "predicate": "relevance", "value": "high", "action": "add"|"remove"}
    The tag is pushed as a non-local tag so it syncs to the source MISP server.
    """
    data, err = _json_object()
    if err:
        return err
    source_id = data.get("source") or _SCRAPER_SOURCE_ID
    predicate = (data.get("predicate") or "").strip().lower()
    value = (data.get("value") or "").strip().lower()
    action = data.get("action", "add")
    if predicate not in _CTI_EVAL_PREDICATES:
        return jsonify({"ok": False, "error": f"Unknown predicate: {predicate!r}"}), 400
    if value not in settings.LEVELS:
        return jsonify({"ok": False, "error": f"Unknown value: {value!r}"}), 400
    if action not in ("add", "remove"):
        return jsonify({"ok": False, "error": "action must be add or remove"}), 400
    if not _is_collected(uuid, source_id):
        return jsonify({"ok": False, "error": "Event not found"}), 404

    misp, err_msg = _misp_for_source(source_id)
    if misp is None:
        return jsonify({"ok": False, "error": err_msg}), 502

    tag_name = f'{_CTI_EVAL_NAMESPACE}:{predicate}="{value}"'
    # An added value goes on before the earlier one comes off: refused, the
    # event keeps the one it had.
    try:
        if action == "remove":
            r = misp.untag(uuid, tag_name)
        else:
            r = misp.tag(uuid, tag_name, local=False)
        if isinstance(r, dict) and "errors" in r:
            return jsonify({"ok": False, "error": str(r["errors"])}), 400
    except Exception as exc:
        logger.warning("cti_tag could not %s %s on %s: %s", action, tag_name, uuid, exc)
        return jsonify({"ok": False, "error": f"Could not {action} the tag."}), 502

    audit.record("tag" if action == "add" else "untag", "misp-event", entity_id=uuid, details=tag_name)
    # The score is changed from here on: what fails after it is a warning.
    warnings = []
    if action == "add":
        try:
            _drop_other_values(misp, uuid, predicate, tag_name)
        except Exception as exc:
            logger.warning("Could not remove the earlier %s of %s: %s", predicate, uuid, exc)
            warnings.append(f"its earlier {predicate} could not be removed; remove it in MISP")
    # MISP unpublishes an event whose global tags change, and another server's
    # events are read published only, by this page and by the analyser alike.
    if _is_remote_source(source_id) and not misp_store.publish_event(misp, uuid, f"{uuid} again after its score"):
        warnings.append("the event could not be published again; publish it in MISP to keep it on this page "
                        "and in the analysis")
    try:
        event_state.scored_by_analyst(event_state.source_of(source_id), uuid)
    except Exception as exc:
        logger.warning("Could not record the score of %s for the analyser: %s", uuid, exc)
        warnings.append("a run of the analyser going now may not see it")
    if action == "add" and predicate == "relevance" and relevance.pushes(value):
        try:
            _reopen(uuid, source_id, misp, "pushed into the analysis by its relevance score")
        except Exception as exc:
            logger.warning("Could not reopen %s for the analyser: %s", uuid, exc)
            warnings.append("the event could not be opened again for the analyser; score it again to retry")

    # Refresh this event in local cache so the new CTI-evaluation tag appears immediately.
    _refresh_cached_event(uuid, source_id, misp, context="cti_tag")
    reply = {"ok": True, "tag": tag_name}
    if warnings:
        done = "is set" if action == "add" else "is removed"
        reply["warning"] = f"{predicate.capitalize()} {done}, but " + "; ".join(warnings) + "."
    return jsonify(reply)


def _drop_other_values(misp, uuid, predicate, tag_name):
    """Take an earlier value of the same score off the event. The taxonomy
    allows one, and MISP does not enforce it: with "low" and "very-high" both
    there, what the analyser read depended on the order of the tags."""
    event = misp_store._check(misp.get_event(uuid, pythonify=True), "read the event")
    prefix = f'{_CTI_EVAL_NAMESPACE}:{predicate}="'
    for tag in event.tags:
        if tag.name.startswith(prefix) and tag.name != tag_name:
            misp_store._check(misp.untag(uuid, tag.name), "remove the earlier score")


def _reopen(uuid, source_id, misp, why):
    """Open an event the analyser closed again: after an analyst's relevance
    score pushed it into the alerts or the briefing, as the analyser does not
    read a rejected event and would never see the push, or for review by hand.
    On another MISP server the event is reopened in zsazsa, as that is where it
    was closed."""
    if _is_remote_source(source_id):
        event_state.reopen(source_id, uuid)
    else:
        event = misp_store._check(misp.get_event(uuid, pythonify=True), "read the event")
        if collection_cache.WORKFLOW_REJECTED_TAG not in {t.name for t in event.tags}:
            return
        if not tagger.set_workflow_state(misp, event, "incomplete"):
            raise RuntimeError("MISP refused the workflow state")
    audit.record("reopen", "misp-event", entity_id=uuid, details=why)


def _flag_for_followup(misp, uuid) -> str:
    """Flag an event for follow-up: the local tag in MISP, then the cache the
    pages and the analyser read the flag from. Returns MISP's error, or ""."""
    err_text = _misp_response_errors(misp.tag(uuid, collection_cache.followup_tag(), local=True))
    if err_text:
        return err_text
    collection_cache.flag_event(uuid)
    audit.record("flag", "misp-event", entity_id=uuid)
    return ""


@bp.route("/<string:uuid>/review-by-hand", methods=["POST"])
def review_by_hand(uuid):
    """Flag an event for follow-up and open it again if the analyser closed it,
    for an analyst to deal with on this page. The analyser does not reject an
    event flagged for follow-up, so its next run leaves it open.

    POST JSON: {"source": "<source_id>"}
    """
    data, err = _json_object()
    if err:
        return err
    source_id = data.get("source") or _SCRAPER_SOURCE_ID
    if not _is_collected(uuid, source_id):
        return jsonify({"ok": False, "error": "Event not found"}), 404
    misp, err_msg = _misp_for_source(source_id)
    if misp is None:
        return jsonify({"ok": False, "error": err_msg}), 502

    # The flag goes on first: reopened without it, the next run closes the
    # event again.
    if not collection_cache.is_flagged(uuid):
        try:
            err_text = _flag_for_followup(misp, uuid)
        except Exception as exc:
            logger.warning("review_by_hand could not flag %s: %s", uuid, exc)
            err_text = "Could not flag the event for follow-up."
        if err_text:
            return jsonify({"ok": False, "error": err_text}), 502
    try:
        _reopen(uuid, source_id, misp, "for review by hand")
    except Exception as exc:
        logger.warning("review_by_hand could not reopen %s: %s", uuid, exc)
        return jsonify({"ok": False, "error": "The event is flagged for follow-up, but could not be opened again."}), 502
    _refresh_cached_event(uuid, source_id, misp, context="review by hand")
    return jsonify({"ok": True})


_SCOPE_TAG_ALLOWED_PREFIXES = (
    'misp-galaxy:country=',
    'misp-galaxy:target-information=',
    'misp-galaxy:sector=',
    'misp-galaxy:threat-actor=',
    'misp-galaxy:mitre-attack-pattern=',
)


@bp.route("/<string:uuid>/scope-tag", methods=["POST"])
def scope_tag(uuid):
    """Add or remove a galaxy scope tag on a collection event.

    POST JSON: {"source": "...", "tag": "misp-galaxy:country=...", "action": "add"|"remove"}
    """
    data, err = _json_object()
    if err:
        return err
    source_id = data.get("source") or _SCRAPER_SOURCE_ID
    tag_name = (data.get("tag") or "").strip()
    action = data.get("action", "add")

    if not tag_name:
        return jsonify({"ok": False, "error": "tag is required"}), 400
    if not any(tag_name.startswith(p) for p in _SCOPE_TAG_ALLOWED_PREFIXES):
        return jsonify({"ok": False, "error": "Only galaxy scope tags may be applied"}), 400
    if action not in ("add", "remove"):
        return jsonify({"ok": False, "error": "action must be add or remove"}), 400
    if not _is_collected(uuid, source_id):
        return jsonify({"ok": False, "error": "Event not found"}), 404

    misp, err_msg = _misp_for_source(source_id)
    if misp is None:
        return jsonify({"ok": False, "error": err_msg}), 502

    try:
        if action == "remove":
            r = misp.untag(uuid, tag_name)
            err_text = _misp_response_errors(r)
            if err_text:
                return jsonify({"ok": False, "error": err_text}), 400
        else:
            r = misp.tag(uuid, tag_name)
            err_text = _misp_response_errors(r)
            if err_text:
                misp_store._ensure_tag(misp, tag_name)
                r = misp.tag(uuid, tag_name)
                err_text = _misp_response_errors(r)
                if err_text:
                    return jsonify({"ok": False, "error": err_text}), 400
    except Exception as exc:
        logger.warning("scope_tag failed for %s: %s", uuid, exc)
        return jsonify({"ok": False, "error": "Could not apply tag"}), 502

    # As after a score: MISP unpublishes an event whose global tags change, and
    # another server's events are read published only, here and by the analyser.
    if _is_remote_source(source_id):
        misp_store.publish_event(misp, uuid, f"{uuid} again after its scope")
    _refresh_cached_event(uuid, source_id, misp, context="scope_tag")

    audit.record("tag", "collection-scope", entity_id=uuid, details=f"{action}: {tag_name}")
    return jsonify({"ok": True, "tag": tag_name, "action": action})


_WORKFLOW_STATE_PREFIX = "workflow:state="
def _force_workflow_tag(row: dict, tag_name: str) -> None:
    """Overwrite the cached row's workflow:state tag with the one we just applied.

    MISP can take a moment to reflect a tag change in get_event responses, so a
    refetch right after tagging may still return the old workflow:state tag.
    Forcing it here keeps the cache consistent with what we just wrote, without
    waiting for a full cache refresh.
    """
    tags = [t for t in row.get("tags", []) if not t.startswith(_WORKFLOW_STATE_PREFIX)]
    tags.append(tag_name)
    row["tags"] = tags


def _force_dismissed_tag(row: dict, tag_name: str) -> None:
    """Make sure the cached row has the dismiss tag we just applied.

    Same reason as _force_workflow_tag: MISP may still return the old tag list
    when the row is refetched right after the write.
    """
    tags = row.get("tags", [])
    if tag_name not in tags:
        row["tags"] = tags + [tag_name]


def _apply_dismiss_tag(misp, event, source_id: str) -> tuple[bool, str]:
    """Tag a single event as dismissed.

    Returns (changed, error). A False without an error means the event already
    had the tag.
    """
    uuid = event.uuid
    tag_name = collection_cache.dismissed_tag()
    if any(getattr(t, "name", "") == tag_name for t in (getattr(event, "tags", []) or [])):
        return False, ""

    try:
        resp = misp.tag(uuid, tag_name, local=True)
        err_text = _misp_response_errors(resp)
        if err_text:
            logger.warning("dismiss: MISP refused the tag on %s: %s", uuid, err_text)
            return False, "Could not apply the dismiss tag."
    except Exception as exc:
        logger.warning("dismiss: could not tag %s: %s", uuid, exc)
        return False, "Could not apply the dismiss tag."

    audit.record(
        "dismiss", "misp-event", entity_id=uuid, entity_label=event.info or uuid,
        details=f"applied {tag_name}",
    )
    _refresh_cached_event(
        uuid, source_id, misp, context="dismiss",
        row_mutator=lambda row: _force_dismissed_tag(row, tag_name),
    )
    return True, ""


@bp.route("/queue-for-tlr", methods=["POST"])
def queue_for_tlr():
    """Tag one or more collection events as candidates for the threat landscape report.

    Only events the collection page lists can be queued here: the ids come from
    the request. POST JSON: {"events": [{"uuid": "...", "sourceId": "..."}]}
    """
    data, err = _json_object()
    if err:
        return err
    events = data.get("events") or []
    if not isinstance(events, list) or not events:
        return jsonify({"ok": False, "error": "No events provided"}), 400
    picked = [(str(ev.get("uuid") or "").strip(), str(ev.get("sourceId") or _SCRAPER_SOURCE_ID).strip())
              if isinstance(ev, dict) else ("", "") for ev in events]
    return jsonify(queue_events_for_tlr(picked, collected_only=True, audit_type="collection-tlr-queue"))


def queue_events_for_tlr(events, collected_only, audit_type, audit_id=None, audit_label=None):
    """Put (uuid, source_id) pairs in the threat landscape queue.

    Applies zsazsa:product="threat-landscape-report" and advances workflow state
    from 'incomplete' to 'ongoing'. Events already at 'complete' are not regressed.
    With ``collected_only`` an event the collection page does not list is
    refused; without it, as for the stored sources of a product, an event older
    than the collection window is queued and cached, and the cache keeps it from
    then on. Returns the JSON answer, whose message names each event that could
    not be queued and why.
    """
    tagged, problems = 0, []
    for uuid, source_id in events:
        problem = _queue_one_for_tlr(uuid, source_id, collected_only)
        if problem:
            problems.append(f"{_event_label(uuid)}: {problem}")
            # Quoted: the ids come from the request, and a line break in one
            # would start a log record of its own.
            logger.warning("queue for the threat landscape: %r from %r not queued: %r", uuid, source_id, problem)
        else:
            tagged += 1

    message = f"{tagged} event{'s' if tagged != 1 else ''} queued for the threat landscape report."
    if problems:
        message += f" Not queued: {'; '.join(problems)}."
    audit.record("tag", audit_type, entity_id=audit_id, entity_label=audit_label,
                 details=f"queued {tagged} event(s) for threat landscape"
                         + (f"; not queued: {'; '.join(problems)}" if problems else ""))
    return {"ok": not problems, "tagged": tagged, "errors": len(problems), "message": message}


def _queue_one_for_tlr(uuid, source_id, collected_only):
    """Queue one event for the threat landscape. Returns why not, or ""."""
    if not uuid:
        return "no event was named"
    cached = [row["source_id"] for row in collection_cache.get_events_by_uuids([uuid])]
    if collected_only and source_id not in cached:
        return f"it is not on Data collection under the source {source_id}"
    if cached and source_id not in cached:
        # A product of the analyser names a manual entry's source "webapp";
        # Data collection lists it under the manual source it came in through.
        source_id = cached[0]
    misp_client, why = _misp_for_source(source_id)
    if misp_client is None:
        return f"the source {source_id} cannot be reached: {why}"
    problem = misp_store.product_source_problem(uuid, "threat-landscape-report", misp_client=misp_client)
    # The helper patches the confirmed tags into the cache. An event older than
    # the collection window is not in it yet, so it is read and cached here.
    if not problem and not cached:
        _refresh_cached_event(uuid, source_id, misp_client, context="queueing it for the threat landscape")
    return problem


def _event_label(uuid):
    """The title of a cached event, or its uuid when it is not cached."""
    rows = collection_cache.get_events_by_uuids([uuid]) if uuid else []
    return f'"{rows[0]["info"]}"' if rows and rows[0].get("info") else (uuid or "an event")


@bp.route("/bulk-reject-excluded", methods=["POST"])
def bulk_reject_excluded():
    """Set aside every cached event whose title matches DAILY_BRIEFING_TITLE_EXCLUSIONS.

    Events on our own MISP get workflow:state="rejected", events from another
    MISP server get the dismiss tag, the same split as the reject button on a
    single event. Events already set aside are skipped.

    Returns JSON: {ok, rejected, dismissed, already_rejected, already_dismissed,
                   errors, message}
    """
    excl_patterns = analyser_pipeline.daily_briefing_title_exclusions()
    if not excl_patterns:
        return jsonify({"ok": True, "rejected": 0, "dismissed": 0, "already_rejected": 0,
                        "already_dismissed": 0, "not_rejected": [], "errors": 0,
                        "message": "No exclusion patterns configured."})

    data, err = _json_object()
    if err:
        return err
    requested_uuids = {
        (u or "").strip()
        for u in (data.get("uuids") or [])
        if (u or "").strip()
    }

    all_source_ids = [s["id"] for s in _sources()]
    events = collection_cache.get_events(all_source_ids, [], None)
    if requested_uuids:
        events = [ev for ev in events if (ev.get("uuid") or "") in requested_uuids]

    dismissed_tag = collection_cache.dismissed_tag()
    to_set_aside = []
    already_rejected = already_dismissed = 0
    for ev in events:
        if not analyser_pipeline.title_excluded(ev.get("info") or "", excl_patterns):
            continue
        tags = ev.get("tags", [])
        if collection_cache.WORKFLOW_REJECTED_TAG in tags:
            already_rejected += 1
        elif dismissed_tag in tags:
            already_dismissed += 1
        else:
            to_set_aside.append(ev)

    source_cache: dict[str, tuple] = {}
    rejected = dismissed = errors = 0
    not_rejected = []

    for ev in to_set_aside:
        src_id = ev.get("source_id") or _SCRAPER_SOURCE_ID
        if src_id not in source_cache:
            m, err_msg = _misp_for_source(src_id)
            if m is None:
                logger.warning("bulk_reject_excluded: cannot connect to %s: %s", src_id, err_msg)
            source_cache[src_id] = (m, _is_remote_source(src_id))
        misp, remote = source_cache[src_id]
        if misp is None:
            errors += 1
            continue
        uuid = ev.get("uuid")
        try:
            event = misp.get_event(uuid, pythonify=True)
            if event is None or isinstance(event, dict):
                logger.warning("bulk_reject_excluded: cannot load event %s", uuid)
                errors += 1
                continue
            if remote:
                changed, error = _apply_dismiss_tag(misp, event, src_id)
                if error:
                    errors += 1
                elif changed:
                    dismissed += 1
                continue
            if not tagger.set_workflow_state(misp, event, "rejected"):
                raise RuntimeError("MISP refused the workflow state")
            rejected += 1
            audit.record("tag", "misp-event", entity_id=uuid, details=collection_cache.WORKFLOW_REJECTED_TAG)
            _refresh_cached_event(uuid, src_id, misp, context="bulk_reject_excluded")
        except Exception as exc:
            logger.warning("bulk_reject_excluded: failed to tag %s: %s", uuid, exc)
            errors += 1
            not_rejected.append(uuid)

    parts = []
    if rejected:
        parts.append(f"{rejected} event(s) set to rejected")
    if dismissed:
        parts.append(f"{dismissed} event(s) dismissed")
    if already_rejected:
        parts.append(f"{already_rejected} already rejected")
    if already_dismissed:
        parts.append(f"{already_dismissed} already dismissed")
    if errors:
        parts.append(f"{errors} error(s)")
    return jsonify({"ok": True, "rejected": rejected, "dismissed": dismissed,
                    "already_rejected": already_rejected, "already_dismissed": already_dismissed,
                    "not_rejected": not_rejected, "errors": errors,
                    "message": ", ".join(parts) or "No events changed"})


_BULK_SUMMARISE_LIMIT = 10


@bp.route("/bulk-flag", methods=["POST"])
def bulk_flag():
    """Flag one or more selected collection events for follow-up review.

    POST JSON: {"events": [{"uuid": "...", "sourceId": "..."}]}
    Events already flagged are left untouched.
    Returns JSON: {ok, flagged, already_flagged, errors, message}
    """
    data, err = _json_object()
    if err:
        return err
    events = data.get("events") or []
    if not events:
        return jsonify({"ok": False, "error": "No events provided"}), 400

    misp_cache: dict[str, object] = {}
    flagged = already_flagged = errors = 0

    for ev in events:
        uuid = (ev.get("uuid") or "").strip()
        source_id = (ev.get("sourceId") or _SCRAPER_SOURCE_ID).strip()
        if not uuid:
            continue
        if not _is_collected(uuid, source_id):
            errors += 1
            continue
        if collection_cache.is_flagged(uuid):
            already_flagged += 1
            continue

        if source_id not in misp_cache:
            m, err_msg = _misp_for_source(source_id)
            if m is None:
                logger.warning("bulk_flag: no MISP client for %s: %s", source_id, err_msg)
            misp_cache[source_id] = m
        misp = misp_cache[source_id]
        if misp is None:
            errors += 1
            continue

        try:
            err_text = _flag_for_followup(misp, uuid)
            if err_text:
                logger.warning("bulk_flag: MISP error for %s: %s", uuid, err_text)
                errors += 1
                continue
            _refresh_cached_event(uuid, source_id, misp, context="bulk_flag")
            flagged += 1
        except Exception as exc:
            logger.warning("bulk_flag: failed to flag %s: %s", uuid, exc)
            errors += 1

    parts = [f"{flagged} event(s) flagged"]
    if already_flagged:
        parts.append(f"{already_flagged} already flagged")
    if errors:
        parts.append(f"{errors} error(s)")
    return jsonify({"ok": True, "flagged": flagged, "already_flagged": already_flagged,
                    "errors": errors, "message": ", ".join(parts)})


@bp.route("/bulk-reject", methods=["POST"])
def bulk_reject():
    """Set aside one or more selected collection events.

    Events on our own MISP get workflow:state="rejected"; events from another
    MISP server get the local dismiss tag instead, since their workflow state
    belongs to that server.

    POST JSON: {"events": [{"uuid": "...", "sourceId": "..."}]}
    Events already rejected or dismissed are left untouched.
    Returns JSON: {ok, rejected, already_rejected, dismissed, already_dismissed,
                   errors, message}
    """
    data, err = _json_object()
    if err:
        return err
    events = data.get("events") or []
    if not events:
        return jsonify({"ok": False, "error": "No events provided"}), 400

    # Client and kind per source, so listing the sources (a MISP call) happens
    # once per source rather than once per event.
    source_cache: dict[str, tuple] = {}
    rejected = already_rejected = dismissed = already_dismissed = errors = 0
    set_aside = set()

    for ev in events:
        uuid = (ev.get("uuid") or "").strip()
        source_id = (ev.get("sourceId") or _SCRAPER_SOURCE_ID).strip()
        if not uuid:
            continue
        if not _is_collected(uuid, source_id):
            errors += 1
            continue

        if source_id not in source_cache:
            m, err_msg = _misp_for_source(source_id)
            if m is None:
                logger.warning("bulk_reject: no MISP client for %s: %s", source_id, err_msg)
            source_cache[source_id] = (m, _is_remote_source(source_id))
        misp, remote = source_cache[source_id]
        if misp is None:
            errors += 1
            continue

        try:
            event = misp.get_event(uuid, pythonify=True)
        except Exception as exc:
            logger.warning("bulk_reject: cannot load %s: %s", uuid, exc)
            errors += 1
            continue
        if not event or isinstance(event, dict):
            errors += 1
            continue

        if remote:
            changed, error = _apply_dismiss_tag(misp, event, source_id)
            if error:
                errors += 1
            else:
                set_aside.add(uuid)
                dismissed += bool(changed)
                already_dismissed += not changed
            continue

        currently_rejected = any(
            getattr(t, "name", "") == collection_cache.WORKFLOW_REJECTED_TAG
            for t in (getattr(event, "tags", []) or [])
        )
        if currently_rejected:
            already_rejected += 1
            set_aside.add(uuid)
            continue

        try:
            if not tagger.set_workflow_state(misp, event, "rejected"):
                raise RuntimeError("MISP refused the workflow state")
            audit.record(
                "reject", "misp-event", entity_id=uuid, entity_label=event.info or uuid,
                details=f"applied {collection_cache.WORKFLOW_REJECTED_TAG}",
            )
            _refresh_cached_event(
                uuid, source_id, misp, context="bulk_reject",
                row_mutator=lambda row: _force_workflow_tag(row, collection_cache.WORKFLOW_REJECTED_TAG),
            )
            rejected += 1
            set_aside.add(uuid)
        except Exception as exc:
            logger.warning("bulk_reject: failed to reject %s: %s", uuid, exc)
            errors += 1

    parts = []
    if rejected:
        parts.append(f"{rejected} event(s) rejected")
    if dismissed:
        parts.append(f"{dismissed} event(s) dismissed")
    if already_rejected:
        parts.append(f"{already_rejected} already rejected")
    if already_dismissed:
        parts.append(f"{already_dismissed} already dismissed")
    if errors:
        parts.append(f"{errors} error(s)")
    return jsonify({"ok": True, "rejected": rejected, "already_rejected": already_rejected,
                    "dismissed": dismissed, "already_dismissed": already_dismissed,
                    "not_rejected": [ev["uuid"] for ev in events
                                     if ev.get("uuid") and ev["uuid"].strip() not in set_aside],
                    "errors": errors, "message": ", ".join(parts) or "No events changed"})


def _run_summarise_job(job_id: str, batch: list[dict], user: str,
                       skipped: int = 0, run_action: str = "", mode: str = "report") -> None:
    """Summarise the given events, one model call per summary, reporting progress.

    ``user`` is the analyst who asked, read from the request before this thread
    started. ``skipped`` is what the caller already left out because the batch
    was capped. ``run_action`` records the work in the analyser run history under
    that name; a single event is left out of it, so the history stays about
    batch runs. ``mode`` is one of _SUMMARY_MODES; a batch only summarises reports.
    """
    uuids = [(ev.get("uuid") or "").strip() for ev in batch if (ev.get("uuid") or "").strip()]
    cached = {(row["uuid"], row["source_id"]): row for row in collection_cache.get_events_by_uuids(uuids)}
    summarised = event_summaries = 0
    failures = []

    run_id = log_pipeline_run_start(run_action, triggered_by="data collection") if run_action else 0
    job_store.update_job(job_id, status="running", message=f"Summarising {len(batch)} event(s)...")

    try:
        # A batch can mix sources, so both the source list and the connections
        # are resolved once here and shared by every event that needs them. All
        # manual sources live on the webapp MISP and share its connection.
        sources = _summarisable_sources()
        connections = {}
        for position, ev in enumerate(batch, start=1):
            uuid = (ev.get("uuid") or "").strip()
            source_id = (ev.get("sourceId") or _SCRAPER_SOURCE_ID).strip()
            job_store.update_job(job_id, message=f"Event {position} of {len(batch)}: generating summary")

            src = sources.get(source_id)
            if not uuid or src is None or not _is_collected(uuid, source_id):
                skipped += 1
                continue
            row = cached.get((uuid, source_id), {})
            # What the event still lacks: a summary of its report, which needs one
            # to summarise, and the module's summary of the event.
            report_summary = mode != "event" and row.get("source_report_count") and not row.get("has_ai_summary")
            event_summary = mode != "report" and _may_summarise_event(src) and not row.get("has_ai_event_summary")
            if not (report_summary or event_summary):
                skipped += 1
                continue

            key = source_id if src["kind"] == "misp" else src["kind"]
            if key not in connections:
                connections[key] = _connect_source(src)
            misp, why_not = connections[key]
            if misp is None:
                failures.append(f"{uuid[:8]}: {why_not}")
                job_store.append_log(job_id, failures[-1])
                continue

            # MISP's own JSON, which the AI-connector module is given as MISP gives
            # it: PyMISP writes some dates in a form the module reads wrongly.
            try:
                misp_json = misp.get_event(uuid)
            except Exception as exc:
                logger.warning("bulk_summarise: cannot load %s: %s", uuid, exc)
                failures.append(f"{uuid[:8]}: could not be loaded from MISP")
                job_store.append_log(job_id, failures[-1])
                continue
            if not isinstance(misp_json, dict) or not isinstance(misp_json.get("Event"), dict):
                failures.append(f"{uuid[:8]}: not found on {source_id}")
                job_store.append_log(job_id, failures[-1])
                continue
            event = MISPEvent()
            event.load(copy.deepcopy(misp_json))  # load() takes the dict apart

            # The model can hold this for minutes, and the job cannot report
            # progress from inside one call, so keep it visibly alive instead.
            with job_store.heartbeat(job_id, f"Event {position} of {len(batch)}: generating summary"):
                outcomes = []
                if report_summary:
                    outcomes.append(("report", *_generate_ai_summary(misp, event, source_id, user=user,
                                                                     kind=src["kind"])))
                if event_summary:
                    outcomes.append(("event", *_generate_event_summary(misp, event, misp_json["Event"], source_id,
                                                                       user=user)))
            for what, ok, message, _status in outcomes:
                line = f"{event.info or uuid[:8]}: {message}"
                if not ok:
                    logger.warning("bulk_summarise: failed for %s: %s", uuid, message)
                    failures.append(line)
                elif what == "report":
                    summarised += 1
                else:
                    event_summaries += 1
                job_store.append_log(job_id, line)

        parts = []
        if mode != "event":
            parts.append(f"{summarised} summary/summaries created")
        if mode != "report":
            parts.append(f"{event_summaries} event summary/summaries created")
        if skipped:
            parts.append(f"{skipped} skipped")
        if failures:
            parts.append(f"{len(failures)} error(s)")
        result = {"summarised": summarised, "event_summaries": event_summaries, "skipped": skipped,
                  "errors": len(failures), "message": ", ".join(parts)}
        status = "failed" if failures and not (summarised or event_summaries) else "completed"
        log_pipeline_run_end(run_id, status, result)
        job_store.update_job(job_id, status=status, result=result, message=result["message"],
                             error=failures[-1] if status == "failed" else None)
    except Exception as exc:
        log_pipeline_run_end(run_id, "failed")
        job_store.update_job(job_id, status="failed", error=str(exc), message=f"Failed: {exc}")
        logger.exception("Summarise job %s failed", job_id)


@bp.route("/bulk-summarise", methods=["POST"])
@rate_limited("collection_summarise", limit=15, window_s=60)
def bulk_summarise():
    """Start LLM summaries for a batch of selected collection events.

    POST JSON: {"events": [{"uuid": "...", "sourceId": "..."}]}
    One LLM call per event takes long enough that the work runs on a background
    thread: this answers with a job id, and the job holds the progress and the
    outcome so they survive the analyst leaving the page. Events from a source we
    cannot write the summary back to, events without a report and events that
    already have a summary are skipped, and only the first _BULK_SUMMARISE_LIMIT
    events are processed.
    Returns JSON: {ok, job_id, message}
    """
    data, err = _json_object()
    if err:
        return err
    events = data.get("events") or []
    if not events:
        return jsonify({"ok": False, "error": "No events provided"}), 400

    batch = events[:_BULK_SUMMARISE_LIMIT]
    job = job_store.create_job("bulk-summarise", label="AI summaries")
    job_store.update_job(job["id"], events=[ev.get("uuid") for ev in batch if ev.get("uuid")])
    threading.Thread(
        target=_run_summarise_job,
        args=(job["id"], batch, misp_session.current_user_email(),
              len(events) - len(batch), "bulk-summarise"),
        daemon=True, name=job_store.thread_name(job["id"]),
    ).start()

    return jsonify({"ok": True, "job_id": job["id"],
                    "message": f"Summarising {len(batch)} event(s) in the background."})


@bp.route("/<string:uuid>/flag", methods=["POST"])
def flag_for_review(uuid):
    data, err = _json_object()
    if err:
        return err
    source_id = data.get("source") or _SCRAPER_SOURCE_ID
    if not _is_collected(uuid, source_id):
        return jsonify({"ok": False, "error": "Event not found"}), 404
    misp, err_msg = _misp_for_source(source_id)
    if misp is None:
        return jsonify({"ok": False, "error": err_msg}), 502

    try:
        if collection_cache.is_flagged(uuid):
            err_text = _misp_response_errors(misp.untag(uuid, collection_cache.followup_tag()))
            if err_text:
                return jsonify({"ok": False, "error": err_text}), 400
            collection_cache.unflag_event(uuid)
            _refresh_cached_event(uuid, source_id, misp, context="unflag")
            audit.record("unflag", "misp-event", entity_id=uuid)
            return jsonify({"ok": True, "flagged": False})
        else:
            err_text = _flag_for_followup(misp, uuid)
            if err_text:
                return jsonify({"ok": False, "error": err_text}), 400
            _refresh_cached_event(uuid, source_id, misp, context="flag")
            return jsonify({"ok": True, "flagged": True})
    except Exception as exc:
        logger.warning("flag_for_review failed for %s: %s", uuid, exc)
        return jsonify({"ok": False, "error": "Could not update flag."}), 502


@bp.route("/<string:uuid>/reject", methods=["POST"])
def reject_event(uuid):
    """Set workflow:state="rejected" on a single MISP event.

    POST JSON: {"source": "<source_id>"}
    Returns JSON: {ok, rejected: bool, message: str, event_title: str}
    """
    data, err = _json_object()
    if err:
        return err
    source_id = (data.get("source") or _SCRAPER_SOURCE_ID).strip()
    if not _is_collected(uuid, source_id):
        return jsonify({"ok": False, "error": "Event not found"}), 404
    src = _find_source(source_id)
    # As in a bulk reject: another server's workflow state is not ours to change.
    if src and src["kind"] == "misp":
        return jsonify({"ok": False, "error": "Events from another MISP server are dismissed, not rejected."}), 400

    misp, err_msg = _connect_source(src)
    if misp is None:
        return jsonify({"ok": False, "error": err_msg or "Source not available"}), 502

    try:
        event = misp.get_event(uuid, pythonify=True)
    except Exception as exc:
        logger.warning("reject_event: cannot load %s: %s", uuid, exc)
        return jsonify({"ok": False, "error": "Could not load event from source"}), 502
    if not event or isinstance(event, dict):
        return jsonify({"ok": False, "error": "Event not found"}), 404

    event_title = (getattr(event, "info", "") or "").strip() or uuid
    currently_rejected = any(
        getattr(t, "name", "") == collection_cache.WORKFLOW_REJECTED_TAG
        for t in (getattr(event, "tags", []) or [])
    )

    if currently_rejected:
        return jsonify({
            "ok": True,
            "rejected": True,
            "event_title": event_title,
            "message": f"Event '{event_title[:80]}' is already marked as rejected.",
        })

    try:
        if not tagger.set_workflow_state(misp, event, "rejected"):
            raise RuntimeError("MISP refused the workflow state")
        logger.info("reject_event: marked %s rejected (%s)", uuid, event_title)
        audit.record(
            "reject", "misp-event", entity_id=uuid, entity_label=event_title,
            details=f"applied {collection_cache.WORKFLOW_REJECTED_TAG}",
        )
        message = f"Event '{event_title[:80]}' marked as rejected."
    except Exception as exc:
        logger.warning("reject_event failed for %s: %s", uuid, exc)
        return jsonify({"ok": False, "error": "Could not update workflow state."}), 502

    # Refresh cache row so badge/state is immediately visible without a manual refresh
    _refresh_cached_event(
        uuid, source_id, misp, context="reject_event",
        row_mutator=lambda row: _force_workflow_tag(row, collection_cache.WORKFLOW_REJECTED_TAG),
    )

    return jsonify({
        "ok": True,
        "rejected": True,
        "event_title": event_title,
        "message": message,
    })


@bp.route("/<string:uuid>/dismiss", methods=["POST"])
def dismiss_event(uuid):
    """Mark a single event as dismissed with the configured local tag.

    Events pulled from another MISP server carry that server's workflow state,
    which is not ours to change, so an analyst sets them aside with this tag
    instead of rejecting them.

    POST JSON: {"source": "<source_id>"}
    Returns JSON: {ok, dismissed: bool, message: str, event_title: str}
    """
    data, err = _json_object()
    if err:
        return err
    source_id = (data.get("source") or _SCRAPER_SOURCE_ID).strip()
    if not _is_collected(uuid, source_id):
        return jsonify({"ok": False, "error": "Event not found"}), 404

    misp, err_msg = _misp_for_source(source_id)
    if misp is None:
        return jsonify({"ok": False, "error": err_msg or "Source not available"}), 502

    try:
        event = misp.get_event(uuid, pythonify=True)
    except Exception as exc:
        logger.warning("dismiss_event: cannot load %s: %s", uuid, exc)
        return jsonify({"ok": False, "error": "Could not load event from source"}), 502
    if not event or isinstance(event, dict):
        return jsonify({"ok": False, "error": "Event not found"}), 404

    event_title = (getattr(event, "info", "") or "").strip() or uuid
    changed, error = _apply_dismiss_tag(misp, event, source_id)
    if error:
        return jsonify({"ok": False, "error": error}), 502

    if changed:
        message = f"Event '{event_title[:80]}' dismissed."
    else:
        message = f"Event '{event_title[:80]}' was already dismissed."
    return jsonify({
        "ok": True,
        "dismissed": True,
        "event_title": event_title,
        "message": message,
    })
