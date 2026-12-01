"""Extracting an article on Data collection into a MISP event: the job that
reads it, the review of what the model proposed, the editor of the whole
event and the push to a MISP server (webapp.article_events).

Every page and route loads the draft through article_events.get_draft, which
refuses an event that is not an extraction, so an id in the URL never shows,
changes or pushes another event of zsazsa's MISP. Reviewing and editing are
open to every analyst; publishing after a push needs MISP's publish
permission, and without it the event is pushed unpublished.
"""

import json
import logging
import threading

from flask import Blueprint, Response, abort, flash, jsonify, render_template, request, url_for

from core import article_extract
from core.db import log_pipeline_run_end, log_pipeline_run_start
from webapp import article_events, audit, job_store, misp_session, misp_store
from webapp.article_events import ExtractionError
from webapp.rate_limit import rate_limited
from webapp.routes import data_collection
from webapp.utils import json_body

logger = logging.getLogger(__name__)

bp = Blueprint("article_events", __name__, url_prefix="/collection/extract")

_STEPS = [{"id": "read", "label": "Read the article", "state": "pending"},
          {"id": "model", "label": "Ask the model", "state": "pending"},
          {"id": "check", "label": "Check the answer", "state": "pending"},
          {"id": "draft", "label": "Write the draft MISP event", "state": "pending"}]
_EDITS = {"event": article_events.edit_event, "tag": article_events.edit_tag,
          "attribute": article_events.edit_attribute, "attributes": article_events.edit_attributes,
          "object": article_events.edit_object, "reference": article_events.edit_reference,
          "report": article_events.edit_report}


def _draft_or_404(uuid: str):
    event = article_events.get_draft(uuid)
    if event is None:
        abort(404)
    return event


def _state_or_409(event) -> dict:
    try:
        return article_events.load_state(event)
    except ExtractionError as exc:
        abort(409, str(exc))


def _error(exc, status=400):
    return jsonify({"ok": False, "error": str(exc)}), status


def _running(source_uuid: str):
    job = job_store.in_flight_for(source_uuid, article_events.JOB_ACTION)
    return job if job and not job_store.stalled(job) else None


def _run(job_id: str, src: dict, source_uuid: str, user: str, again: bool) -> None:
    job_store.update_job(job_id, status="running", message="Reading the article")
    run_id = log_pipeline_run_start(article_events.JOB_ACTION, triggered_by="data collection")
    error = ""
    try:
        uuid = article_events.extract(src, source_uuid, user, job_id)
        # The page builds the review's address: it is behind the prefix the proxy
        # gives zsazsa, which only a request knows.
        job_store.update_job(job_id, result={"uuid": uuid})
        audit.record("extract-again" if again else "extract", article_events.AUDIT_TYPE, entity_id=uuid,
                     entity_label=source_uuid, details=f"from {src['label']} event {source_uuid}", user=user)
    except ExtractionError as exc:
        error = str(exc)
    except Exception:
        logger.exception("article extraction of %s stopped", source_uuid)
        error = "The extraction stopped before it was done. The log says why."
    if error:
        for step in (job_store.get_job(job_id) or {}).get("steps", []):
            if step.get("state") == "in_progress":
                job_store.set_step(job_id, step["id"], "failed")
        job_store.update_job(job_id, status="failed", error=error, message=error)
    else:
        job_store.update_job(job_id, status="completed", message="The extraction is ready to review")
    log_pipeline_run_end(run_id, "failed" if error else "completed", {"message": error or "extracted"})


def _start(src: dict, source_uuid: str, title: str, again: bool = False):
    running = _running(source_uuid)
    if running:
        return jsonify({"ok": True, "job_id": running["id"], "running": True})
    job = job_store.create_job(article_events.JOB_ACTION, label=f"Extract to a MISP event: {title[:80]}",
                               steps=[dict(s) for s in _STEPS])
    job_store.update_job(job["id"], entity=source_uuid)
    threading.Thread(target=_run, args=(job["id"], src, source_uuid, misp_session.current_user_email(), again),
                     daemon=True, name=job_store.thread_name(job["id"])).start()
    return jsonify({"ok": True, "job_id": job["id"]})


@bp.route("/start", methods=["POST"])
@rate_limited("article_extract", limit=10, window_s=60)
def start():
    """Start extracting an article event. JSON {"uuid", "source"}; answers {"job_id"}."""
    data, err = json_body()
    if err:
        return err
    source_uuid = str(data.get("uuid") or "")
    src = data_collection._find_source(str(data.get("source") or data_collection._SCRAPER_SOURCE_ID))
    if src is None or not data_collection._is_collected(source_uuid, src["id"]):
        return _error("That event is not on Data collection.", 404)
    return _start(src, source_uuid, str(data.get("title") or source_uuid))


@bp.route("/<string:uuid>")
def review(uuid):
    event = _draft_or_404(uuid)
    state = _state_or_409(event)
    view = article_events.review_view(event, state)
    src = data_collection._find_source(state["source"]["server"])
    return render_template("data_collection/extract_review.html", view=view, source_found=src is not None,
                           article_url=url_for("data_collection.detail", uuid=state["source"]["uuid"],
                                               source=state["source"]["server"]),
                           running=_running(state["source"]["uuid"]), **_push_context(event, state))


def _push_context(event, state) -> dict:
    """What the push dialog and the line about earlier pushes need."""
    return {"targets": article_events.public_targets(), "tlp": article_events.event_tlp(event),
            "pushes": article_events.push_history(event, state),
            "tlp_max": article_events.TLP_MAX_DISTRIBUTION, "own_only": article_events.OWN_ONLY_TLP,
            "distributions": article_events.DISTRIBUTIONS, "can_publish": misp_session.current_user_can_publish()}


@bp.route("/<string:uuid>/review", methods=["POST"])
@rate_limited("article_extract_review", limit=30, window_s=60)
def save_review(uuid):
    data, err = json_body()
    if err:
        return err
    _draft_or_404(uuid)
    try:
        view = article_events.save_review(uuid, data, misp_session.current_user_email())
    except ExtractionError as exc:
        return _error(exc)
    except RuntimeError:
        logger.exception("article extraction %s: the review could not be saved", uuid)
        return _error("MISP refused a change, so the review is saved up to that point. The log says why.", 502)
    return jsonify({"ok": True, "view": view})


@bp.route("/<string:uuid>/again", methods=["POST"])
@rate_limited("article_extract", limit=10, window_s=60)
def extract_again(uuid):
    event = _draft_or_404(uuid)
    source = _state_or_409(event)["source"]
    src = data_collection._find_source(source["server"])
    if src is None:
        return _error("The source the article came from is no longer configured.", 404)
    return _start(src, source["uuid"], event.info, again=True)


def _editor_data(event) -> dict:
    view = article_events.editor_view(event)
    view["changes"] = article_events.changes(event.uuid)
    return view


@bp.route("/<string:uuid>/event")
def editor(uuid):
    event = _draft_or_404(uuid)
    state = _state_or_409(event)
    return render_template("data_collection/extract_event.html", view=_editor_data(event), source=state["source"],
                           types=article_events.attribute_types(), templates=article_events.templates(),
                           galaxies={k: v[0] for k, v in article_events.EDITOR_GALAXIES.items()},
                           # The lists the scope panel on Data collection offers, for the same pickers here.
                           scope=misp_store.scope_galaxy_items(),
                           relationships=sorted(article_extract.RELATIONSHIPS),
                           threat_levels=article_events.THREAT_LEVELS, analysis=article_events.ANALYSIS,
                           review_url=url_for("article_events.review", uuid=uuid),
                           article_url=url_for("data_collection.detail", uuid=state["source"]["uuid"],
                                               source=state["source"]["server"]), **_push_context(event, state))


@bp.route("/<string:uuid>/event/<string:kind>", methods=["POST"])
@rate_limited("article_extract_edit", limit=120, window_s=60)
def edit(uuid, kind):
    change = _EDITS.get(kind)
    if change is None:
        abort(404)
    data, err = json_body()
    if err:
        return err
    _draft_or_404(uuid)
    try:
        change(uuid, data, misp_session.current_user_email())
    except ExtractionError as exc:
        return _error(exc)
    except RuntimeError:
        logger.exception("article extraction %s: a %s change was refused", uuid, kind)
        return _error("MISP refused the change. The log says why.", 502)
    return jsonify({"ok": True, "view": _editor_data(article_events.get_draft(uuid))})


@bp.route("/<string:uuid>/misp.json")
def download(uuid):
    """The event as it would be pushed, as MISP JSON. Its TLP decides who may
    have it; the file is what the editor shows."""
    event = _draft_or_404(uuid)
    payload, _local = article_events.portable(event, None, None)
    audit.record("export", article_events.AUDIT_TYPE, entity_id=uuid, entity_label=event.info,
                 details=f"MISP JSON, TLP:{article_events.event_tlp(event).upper()}")
    return Response(json.dumps(payload, indent=2), mimetype="application/json",
                    headers={"Content-Disposition": f'attachment; filename="{uuid}.json"'})


@bp.route("/<string:uuid>/tags")
def tags(uuid):
    _draft_or_404(uuid)
    # The editor's tag panel lists them by taxonomy, also before anything is typed.
    return jsonify({"ok": True, "tags": article_events.tag_suggestions(request.args.get("q", "")[:100], limit=120)})


@bp.route("/<string:uuid>/galaxy")
def galaxy(uuid):
    _draft_or_404(uuid)
    return jsonify({"ok": True, "clusters": article_events.galaxy_clusters(request.args.get("galaxy", ""),
                                                                           request.args.get("q", "")[:100], limit=60)})


@bp.route("/<string:uuid>/template/<string:name>")
def template(uuid, name):
    _draft_or_404(uuid)
    found = article_events.template(name)
    if found is None:
        abort(404)
    return jsonify({"ok": True, "template": found})


@bp.route("/<string:uuid>/push/check")
def push_check(uuid):
    _draft_or_404(uuid)
    try:
        return jsonify({"ok": True, **article_events.push_check(uuid, request.args.get("target", ""))})
    except ExtractionError as exc:
        return _error(exc, 502 if "did not answer" in str(exc) else 400)


@bp.route("/<string:uuid>/push", methods=["POST"])
@rate_limited("article_extract_push", limit=10, window_s=60)
def push(uuid):
    data, err = json_body()
    if err:
        return err
    _draft_or_404(uuid)
    try:
        answer = article_events.push(uuid, data, misp_session.current_user_email(),
                                     misp_session.current_user_can_publish())
    except ExtractionError as exc:
        return _error(exc)
    except RuntimeError:
        # zsazsa's own MISP refused to read the draft or to record the push,
        # which may have gone out. Pushing again updates the event there.
        logger.exception("article extraction %s: the push could not be done or recorded", uuid)
        return _error("zsazsa's own MISP refused a change, so the push may not be recorded. Push again: an event "
                      "pushed before is updated there. The log says why.", 502)
    # The dialog closes on success and the page opens on the line that says
    # where the event went; what else the analyst should know waits there.
    for note in answer["notes"]:
        flash(note, "warning")
    return jsonify(answer)
