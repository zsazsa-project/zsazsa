"""Manual collection source registry routes."""

import logging
import threading

import anthropic
from flask import Blueprint, flash, jsonify, redirect, render_template, request, url_for

import config as _config
from analyser import run_lock
from core.db import get_latest_pipeline_run
from webapp import (audit, collection_cache, job_store, misp_session, misp_store, newsletter_parsers, web_search,
                    web_sources)
from webapp.rate_limit import rate_limited
from webapp.utils import json_body, scraper_enabled

logger = logging.getLogger(__name__)
bp = Blueprint("collection_sources", __name__, url_prefix="/config/sources")

ADMIRALTY_OPTIONS = [
    ("A", "A: Completely reliable"),
    ("B", "B: Usually reliable"),
    ("C", "C: Fairly reliable"),
    ("D", "D: Not usually reliable"),
    ("E", "E: Unreliable"),
    ("F", "F: Reliability cannot be judged"),
]


@bp.before_request
def _site_admins_only():
    return misp_session.refuse_unless_site_admin()


@bp.after_request
def _no_store(response):
    response.headers["Cache-Control"] = "no-store"
    return response


@bp.route("/")
def index():
    sources = misp_store.list_collection_sources()
    misp_servers = getattr(_config, "MISP_SERVERS", []) or []
    cfg = {
        "MISP_SCRAPER_ENABLED": bool(getattr(_config, "MISP_SCRAPER_ENABLED", True)),
        "MISP_URL": getattr(_config, "MISP_URL", ""),
        "MISP_KEY": getattr(_config, "MISP_KEY", ""),
        "MISP_VERIFYCERT": getattr(_config, "MISP_VERIFYCERT", True),
        "MISP_SCRAPER_LIMIT": getattr(_config, "MISP_SCRAPER_LIMIT", 500),
        "MISP_SCRAPER_SINCE_DAYS": getattr(_config, "MISP_SCRAPER_SINCE_DAYS", 30),
        "MISP_SERVERS": misp_servers,
        "SCRAPER_MARKER_TAG": getattr(_config, "SCRAPER_MARKER_TAG", ""),
        "SCRAPER_REDIS_HOST": getattr(_config, "SCRAPER_REDIS_HOST", "127.0.0.1"),
        "SCRAPER_REDIS_PORT": getattr(_config, "SCRAPER_REDIS_PORT", 6379),
        "SCRAPER_REDIS_PASSWORD": getattr(_config, "SCRAPER_REDIS_PASSWORD", ""),
        "SCRAPER_REDIS_CHANNEL": getattr(_config, "SCRAPER_REDIS_CHANNEL", "urls"),
        "IMAP_SOURCES": getattr(_config, "IMAP_SOURCES", []) or [],
    }
    search = web_search.settings()
    search_cannot_run = web_search.cannot_run(search)
    # The key never goes back to the browser, only whether there is one.
    search_key_set = bool(search.pop("WEB_SEARCH_API_KEY"))
    return render_template("collection_sources/list.html",
                           sources=sources, misp_servers=misp_servers, cfg=cfg,
                           scraper_enabled=scraper_enabled(),
                           newsletter_sources=newsletter_parsers.available_sources(),
                           admiralty_options=ADMIRALTY_OPTIONS,
                           web_search=search, web_search_key_set=search_key_set, web_search_cannot_run=search_cannot_run,
                           web_search_models=web_search.MODELS,
                           web_search_estimate=web_search.estimate_per_day(search),
                           web_search_last=get_latest_pipeline_run(web_search.ACTION),
                           web_sources=web_sources.listed(),
                           web_sources_blocked=web_sources.settings()["WEB_SOURCES_BLOCKED_DOMAINS"])


@bp.route("/scraper-seen-sources")
@rate_limited("config_scraper_seen_sources", limit=10, window_s=60)
def scraper_seen_sources():
    """The sites the scraper collected from lately, for the list on the scraper card."""
    days = misp_store.SCRAPER_SEEN_SOURCES_DAYS
    if not scraper_enabled():
        return jsonify({"sources": [], "days": days, "error": "The scraper is not configured."})
    try:
        sources = misp_store.scraper_seen_sources(days)
    except Exception as exc:
        logger.warning("scraper_seen_sources failed: %s", exc)
        return jsonify({"sources": [], "days": days, "error": "Could not search the scraper MISP."}), 502
    return jsonify({"sources": sources, "days": days, "error": None})


@bp.route("/web-search/queries")
@rate_limited("config_web_search_queries", limit=10, window_s=60)
def web_search_queries():
    """What a web search run would search for, without searching."""
    try:
        queries = web_search.queries(web_search.settings())
    except Exception as exc:
        logger.warning("web search queries failed: %s", exc)
        return jsonify({"queries": [], "error": "Could not read the requirements from MISP."}), 502
    return jsonify({"queries": queries, "error": None})


@bp.route("/web-search/unfetched")
@rate_limited("config_web_search_unfetched", limit=10, window_s=60)
def web_search_unfetched():
    """The sites whose articles the web search sent and the scraper could not fetch."""
    days = misp_store.SCRAPER_SEEN_SOURCES_DAYS
    if not scraper_enabled():
        return jsonify({"sites": [], "days": days, "error": "No scraper is configured."})
    try:
        sites = web_search.unfetched_sites(web_search.settings()["WEB_SEARCH_BLOCKED_DOMAINS"])
    except Exception as exc:
        logger.warning("web search unfetched sites failed: %s", exc)
        return jsonify({"sites": [], "days": days, "error": "Could not search the scraper MISP."}), 502
    return jsonify({"sites": sites, "days": days, "error": None})


@bp.route("/web-search/test", methods=["POST"])
@rate_limited("config_web_search_test", limit=10, window_s=60)
def web_search_test():
    """Check the API key and the model, with the key in the form or the one
    stored. Asking for the model costs nothing."""
    data, err = json_body()
    if err:
        return err
    key = str(data.get("api_key") or "").strip() or web_search.settings()["WEB_SEARCH_API_KEY"]
    model = str(data.get("model") or "")
    if not key:
        return jsonify({"ok": False, "error": "Enter an API key."})
    if model not in web_search.MODELS:
        return jsonify({"ok": False, "error": "Choose one of the models offered."})
    try:
        found = web_search.client(key).with_options(timeout=20, max_retries=0).models.retrieve(model)
    except anthropic.AuthenticationError:
        return jsonify({"ok": False, "error": "Anthropic refused the API key."})
    except anthropic.NotFoundError:
        return jsonify({"ok": False, "error": f"Anthropic does not offer {model} to this key."})
    except anthropic.APIError as exc:
        logger.warning("web search connection test failed: %s", exc)
        return jsonify({"ok": False, "error": "Could not reach Anthropic."})
    return jsonify({"ok": True, "model": found.display_name})


@bp.route("/web-search/run", methods=["POST"])
@rate_limited("config_web_search_run", limit=5, window_s=60)
def web_search_run():
    """Run now: a web search run as a background job."""
    reason = web_search.cannot_run(web_search.settings())
    if reason:
        return jsonify({"ok": False, "error": reason}), 400
    holder = run_lock.holder(web_search.ACTION)
    if holder:
        return jsonify({"ok": False, "error": f"A web search is already running: {run_lock.describe(holder)}"}), 409
    user = misp_session.current_user_email()
    job_id = job_store.create_job(web_search.ACTION, label="Web search")["id"]

    def run():
        job_store.update_job(job_id, status="running", message="Building the queries...")
        try:
            result = web_search.run(user, triggered_by="collection sources", job_id=job_id)
        except Exception as exc:
            logger.exception("web search run failed")
            job_store.update_job(job_id, status="failed", error=str(exc), message=f"Failed: {exc}")
            return
        job_store.update_job(job_id, status="completed", result=result, message=result["message"])

    threading.Thread(target=run, daemon=True, name=job_store.thread_name(job_id)).start()
    audit.record("run", "web-search")
    return jsonify({"ok": True, "job_id": job_id})


@bp.route("/new", methods=["GET", "POST"])
def new():
    # Opened from the setup wizard, the form leads back to it. The form posts
    # to its own URL, so the query string is still there after a submit.
    if request.args.get("wizard"):
        back = url_for("setup_wizard.step", name="sources")
    else:
        back = url_for("collection_sources.index")
    if request.method == "POST":
        data = _form_data(request.form)
        if not data["name"]:
            flash("Name is required.", "warning")
            return render_template("collection_sources/form.html", source=None, data=data, back=back,
                                   admiralty_options=ADMIRALTY_OPTIONS)
        try:
            uuid = misp_store.create_collection_source(data)
            # Give the new source a first import now, so it does not read as
            # "never imported" until the worker's next sweep.
            collection_cache.trigger_refresh()
            audit.record("create", "collection_source", entity_id=uuid, entity_label=data["name"])
            flash(f"Source '{data['name']}' created.", "success")
            return redirect(back)
        except Exception as exc:
            flash(f"Could not create source: {exc}", "warning")
    return render_template("collection_sources/form.html", source=None, data={}, back=back,
                           admiralty_options=ADMIRALTY_OPTIONS)


@bp.route("/<string:id>/edit", methods=["GET", "POST"])
def edit(id):
    source = misp_store.get_collection_source(id)
    if source is None:
        return "Source not found", 404
    if request.method == "POST":
        data = _form_data(request.form)
        if not data["name"]:
            flash("Name is required.", "warning")
            return render_template("collection_sources/form.html", source=source, data=data,
                                   admiralty_options=ADMIRALTY_OPTIONS)
        if data.get("enabled") is False and source.enabled:
            block = _requirement_block(source, "disable")
            if block:
                flash(f"{block} Other changes were kept.", "warning")
                data["enabled"] = True
        try:
            misp_store.update_collection_source(id, data)
            audit.record("update", "collection_source", entity_id=id, entity_label=data["name"])
            flash(f"Source '{data['name']}' updated.", "success")
            return redirect(url_for("collection_sources.index"))
        except Exception as exc:
            flash(f"Could not update source: {exc}", "warning")
    data = {
        "name": source.name,
        "owner": source.owner,
        "location": source.location,
        "description": source.description,
        "source_reliability": source.source_reliability,
        "internal": source.internal,
    }
    return render_template("collection_sources/form.html", source=source, data=data,
                           admiralty_options=ADMIRALTY_OPTIONS)


@bp.route("/<string:id>/toggle", methods=["POST"])
def toggle(id):
    source = misp_store.get_collection_source(id)
    if source is None:
        return "Source not found", 404
    new_state = not source.enabled
    if not new_state:
        block = _requirement_block(source, "disable")
        if block:
            flash(block, "warning")
            return redirect(url_for("collection_sources.index"))
    try:
        misp_store.toggle_collection_source(id, new_state)
        if new_state:
            collection_cache.trigger_refresh()
        action = "enabled" if new_state else "disabled"
        audit.record("update", "collection_source", entity_id=id,
                     entity_label=f"{source.name} {action}")
        flash(f"Source '{source.name}' {action}.", "success")
    except Exception as exc:
        flash(f"Could not toggle source: {exc}", "warning")
    return redirect(url_for("collection_sources.index"))


@bp.route("/<string:id>/delete", methods=["POST"])
def delete(id):
    source = misp_store.get_collection_source(id)
    if source is None:
        flash("Source not found.", "warning")
        return redirect(url_for("collection_sources.index"))
    block = _requirement_block(source, "delete")
    if block:
        flash(block, "warning")
        return redirect(url_for("collection_sources.index"))
    try:
        misp_store.delete_collection_source(id)
        audit.record("delete", "collection_source", entity_id=id, entity_label=source.name)
        flash(f"Source '{source.name}' deleted.", "success")
    except Exception as exc:
        flash(f"Could not delete source: {exc}", "warning")
    return redirect(url_for("collection_sources.index"))


_VALID_RELIABILITY = {code for code, _ in ADMIRALTY_OPTIONS}


def _requirement_block(source, verb):
    """Return a warning message if PIRs or GIRs still reference this source, else
    None. Disabling or deleting a referenced source would leave them dangling."""
    pirs = [p for p in misp_store.list_pirs() if source.name in (p.collection_sources or [])]
    girs = [g for g in misp_store.list_girs() if source.name in (g.collection_sources or [])]
    if not (pirs or girs):
        return None
    refs = ", ".join(([f"{len(pirs)} PIR(s)"] if pirs else []) + ([f"{len(girs)} GIR(s)"] if girs else []))
    return (f"Cannot {verb} '{source.name}': referenced in {refs}. "
            "Remove the source from those requirements first.")


def _form_data(form):
    reliability = form.get("source_reliability", "").strip().upper()
    data = {
        "name": form.get("name", "").strip(),
        "owner": form.get("owner", "").strip(),
        "location": form.get("location", "").strip(),
        "description": form.get("description", "").strip(),
        "source_reliability": reliability if reliability in _VALID_RELIABILITY else "",
        "internal": form.get("internal") == "on",
    }
    # The inline edit form has the enabled switch; the new-source form does not.
    if form.get("enabled_field"):
        data["enabled"] = form.get("enabled") == "on"
    return data
