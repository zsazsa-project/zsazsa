import hmac
import logging
import logging.handlers
import os
import secrets
from pathlib import Path

from flask import Flask, abort, g, redirect, request, session, jsonify, render_template, url_for
from flask.sessions import SecureCookieSessionInterface
from markupsafe import Markup
from pymisp.exceptions import PyMISPError
from requests.exceptions import RequestException
from werkzeug.middleware.proxy_fix import ProxyFix

import config
from core import indicators, pymisp_compat, report_document, rulezet_lookup
from webapp import audit, misp_session, org_store, sso_users, collection_cache, indicator_meta_store
from webapp.models import subscribed_products
from webapp.utils import (bold_lead_labels, fill_product_tag_defaults, human_size, list_item_count, markdown_list,
                          md_to_html, md_to_html_inline, md_to_text, nest_headings)
from webapp.version import APP_VERSION


logger = logging.getLogger(__name__)

# PyMISP has to be able to parse the galaxy clusters MISP sends
pymisp_compat.apply()
# A config file from before a product existed lacks that product's tag setting.
fill_product_tag_defaults()


def _setup_file_logging():
    log_file = getattr(config, "LOG_FILE", "data/analyser.log")
    log_level = getattr(logging, getattr(config, "LOG_LEVEL", "INFO"), logging.INFO)
    Path(log_file).parent.mkdir(exist_ok=True)
    root = logging.getLogger()
    if not any(isinstance(h, logging.handlers.RotatingFileHandler) for h in root.handlers):
        fmt = logging.Formatter("%(asctime)s %(name)s %(levelname)s %(message)s")
        handler = logging.handlers.RotatingFileHandler(
            log_file, maxBytes=5 * 1024 * 1024, backupCount=3
        )
        handler.setFormatter(fmt)
        root.setLevel(log_level)
        root.addHandler(handler)
    # Werkzeug logs every HTTP request at INFO; keep those out of the analyser log.
    logging.getLogger("werkzeug").setLevel(logging.WARNING)


class _PrefixSessionInterface(SecureCookieSessionInterface):
    """Scope the session cookie to the path the installation is served under.

    Two installations behind one address would otherwise share one cookie
    with Path=/ and overwrite each other's CSRF token."""

    def get_cookie_path(self, app):
        return request.script_root or super().get_cookie_path(app)


def create_app():
    app = Flask(__name__)
    app.session_interface = _PrefixSessionInterface()

    secret_key = os.environ.get("SECRET_KEY") or getattr(config, "SECRET_KEY", None)
    if not secret_key:
        raise RuntimeError("SECRET_KEY is not configured")
    app.config["SECRET_KEY"] = secret_key
    app.config["TEMPLATES_AUTO_RELOAD"] = True

    _setup_file_logging()
    if pymisp_compat.installed:
        logger.info("PyMISP refuses the default galaxy clusters MISP serves; dropping "
                    "their distribution and sharing group on parse (core/pymisp_compat)")
    audit.init()
    org_store.init_db()
    sso_users.init_db()
    indicator_meta_store.init_db()
    from core.db import init_db as _init_core_db
    _init_core_db()
    collection_cache.start_worker()

    def _csrf_token():
        if "_csrf_token" not in session:
            session["_csrf_token"] = secrets.token_hex(32)
        return session["_csrf_token"]

    # The CSRF check below reads the form, uploads included, before anyone is
    # logged in, so a body has its limit before that. The largest upload is a
    # threat report's PDF; the megabyte over it is for the rest of its form.
    @app.before_request
    def _limit_request_size():
        request.max_content_length = (report_document.max_mb() + 1) * 1024 * 1024

    # The API (webapp/routes/api_v1.py) is not used from a browser: a caller
    # sends its MISP API key instead of a session, and the blueprint checks the
    # key before anything else. These two hooks would refuse it for want of a
    # CSRF token or send it to the MISP login. They go by the path, because a
    # request that matches no route, or uses a method its route does not take,
    # has no blueprint.
    @app.before_request
    def _validate_csrf():
        if request.path.startswith("/api/v1/"):
            return
        if request.method in ("POST", "PUT", "DELETE", "PATCH"):
            token = request.form.get("csrf_token") or request.headers.get("X-CSRF-Token")
            expected = session.get("_csrf_token")
            if not token or not expected or not hmac.compare_digest(token, expected):
                abort(403)

    # Endpoints reachable without a MISP login (capability-URL / public APIs).
    _PUBLIC_ENDPOINTS = {"static", "indicator_feed.public_feed",
                         "threat_actor_profile.diamond_png"}

    @app.before_request
    def _load_misp_user():
        if request.endpoint in _PUBLIC_ENDPOINTS or request.path.startswith("/api/v1/"):
            return
        misp_session.load_request_user()
        if g.misp_user:
            sso_users.record_sighting(g.misp_user)
        login_url = misp_session.login_redirect_url()
        if login_url:
            return redirect(login_url)

    app.jinja_env.globals["csrf_token"] = _csrf_token

    app.jinja_env.globals["app_version"] = APP_VERSION

    def _indicator_lookup_config():
        """What _indicator_lookup.html hands the page: the patterns, the servers
        an indicator can be looked up on and where to ask. Config only."""
        from webapp import misp_store
        return {**indicators.browser_config(),
                "servers": [{"id": s["id"], "label": s["label"]} for s in misp_store.lookup_servers()],
                "lookupUrl": url_for("api.indicator_lookup"), "cveUrl": url_for("api.cve_lookup")}

    app.jinja_env.globals["indicator_lookup_config"] = _indicator_lookup_config
    app.jinja_env.globals["indicator_kind"] = indicators.kind_of

    @app.context_processor
    def _inject_globals():
        return {
            "misp_webapp_url": (config.MISP_WEBAPP_URL or "").rstrip("/"),
            "brand_company": getattr(config, "BRAND_COMPANY", ""),
            "ui_theme": getattr(config, "THEME", "overmind"),
            "current_user_email": misp_session.current_user_email(),
            "current_user_misp_id": (g.get("misp_user") or {}).get("id"),
            "is_site_admin": misp_session.current_user_is_admin(),
            # Read per request, not at startup: the configuration page can
            # switch Rulezet off or clear RULEZET_URL without a restart. The
            # "Search Rulezet" buttons stay disabled while it is off.
            "rulezet_enabled": rulezet_lookup.enabled(),
            "api_enabled": getattr(config, "API_ENABLED", False),
            "subscribed_products": subscribed_products,
        }

    @app.template_filter("md_inline")
    def _md_inline(s):
        """Render a short text field as inline Markdown (links, bold, line breaks)
        without a wrapping block element, for values shown inside a sentence,
        table cell or list item."""
        return Markup(md_to_html_inline(s))

    @app.template_filter("md")
    def _md(s):
        """Render a multi-paragraph text field as block Markdown (used in PDFs and
        other server-rendered output where client-side Markdown is unavailable)."""
        return Markup(md_to_html(s)) if s else ""

    @app.template_filter("bold_lead_labels")
    def _bold_lead_labels(s):
        return bold_lead_labels(s)

    @app.template_filter("markdown_list")
    def _markdown_list(lines):
        return markdown_list(lines)

    @app.template_filter("list_item_count")
    def _list_item_count(lines):
        return list_item_count(lines)

    @app.template_filter("nest_headings")
    def _nest_headings(s):
        return nest_headings(s)

    @app.template_filter("md_text")
    def _md_text(s):
        return md_to_text(s)

    @app.template_filter("slug")
    def _slug(s):
        if not s:
            return ""
        return (
            s.lower()
            .replace("'", "")
            .replace("+", "-")
            .replace(":", "")
            .replace(" ", "-")
        )

    @app.template_filter("mitre")
    def _mitre(s):
        """Expand a bare ATT&CK technique id to "T1566 - Phishing"."""
        # Imported here: misp_store imports back from this package, so it cannot
        # be pulled in while this module is still executing.
        from webapp.misp_store import mitre_technique_label

        return mitre_technique_label(s)

    @app.template_filter("galaxy_values")
    def _galaxy_values(values, items):
        from webapp.misp_store import galaxy_values

        return galaxy_values(values, items)

    @app.template_filter("technique_parts")
    def _technique_parts(s):
        from webapp.misp_store import technique_parts

        return technique_parts(s)

    @app.template_filter("filesize")
    def _filesize(size):
        """Format a byte count the way the notifications do, e.g. "20.4 KB"."""
        return human_size(size)

    @app.template_filter("scope_rows")
    def _scope_rows(story):
        """A briefing story's (label, values) scope pairs, as the e-mail shows them."""
        from webapp.misp_store import briefing_story_scope_rows

        return briefing_story_scope_rows(story)

    @app.template_filter("assessment_rows")
    def _assessment_rows(fia):
        """A flash intel alert's filled-in "Why it matters" (label, value) pairs."""
        from webapp.misp_store import fia_assessment_rows

        return fia_assessment_rows(fia)

    from webapp.routes.dashboard import bp as dashboard_bp
    from webapp.routes.stakeholders import bp as stakeholders_bp
    from webapp.routes.requirements import bp as requirements_bp
    from webapp.routes.stats import bp as stats_bp
    from webapp.routes.export import bp as export_bp
    from webapp.routes.logs import bp as logs_bp
    from webapp.routes.config_page import bp as config_page_bp
    from webapp.routes.data_collection import bp as data_collection_bp
    from webapp.routes.report_import import bp as report_import_bp
    from webapp.routes.article_events import bp as article_events_bp
    from webapp.routes.rfi import bp as rfi_bp
    from webapp.routes.products import bp as products_bp
    from webapp.routes.indicator_feed import bp as indicator_feed_bp
    from webapp.routes.threat_actor_profile import bp as threat_actor_profile_bp
    from webapp.routes.flash_intel import bp as flash_intel_bp
    from webapp.routes.community import bp as community_bp
    from webapp.routes.vea import bp as vea_bp
    from webapp.routes.detection_eng import bp as detection_eng_bp
    from webapp.routes.campaigns import bp as campaigns_bp
    from webapp.routes.daily_briefing import bp as daily_briefing_bp
    from webapp.routes.threat_landscape import bp as threat_landscape_bp
    from webapp.routes.api import bp as api_bp
    from webapp.routes.api_v1 import bp as api_v1_bp
    from webapp.routes import api_v1_requirements  # noqa: F401 - adds the PIRs and GIRs to api_v1_bp
    from webapp.routes import api_v1_stakeholders  # noqa: F401 - adds the stakeholders to api_v1_bp
    from webapp.routes import api_v1_rfis  # noqa: F401 - adds the RFIs to api_v1_bp
    from webapp.routes import api_v1_products  # noqa: F401 - adds the products to api_v1_bp
    from webapp.routes import api_v1_campaigns  # noqa: F401 - adds the campaign profile writes to api_v1_bp
    from webapp.routes import api_v1_threat_actor_profiles  # noqa: F401 - adds the threat actor profile writes
    from webapp.routes.collection_sources import bp as collection_sources_bp
    from webapp.routes.pipeline import bp as pipeline_bp
    from webapp.routes.setup_wizard import bp as setup_wizard_bp

    app.register_blueprint(dashboard_bp)
    app.register_blueprint(stakeholders_bp, url_prefix="/stakeholders")
    app.register_blueprint(requirements_bp)
    app.register_blueprint(stats_bp)
    app.register_blueprint(export_bp, url_prefix="/export")
    app.register_blueprint(logs_bp)
    app.register_blueprint(config_page_bp)
    app.register_blueprint(data_collection_bp)
    app.register_blueprint(report_import_bp)
    app.register_blueprint(article_events_bp)
    app.register_blueprint(rfi_bp)
    app.register_blueprint(products_bp)
    app.register_blueprint(indicator_feed_bp)
    app.register_blueprint(threat_actor_profile_bp)
    app.register_blueprint(flash_intel_bp)
    app.register_blueprint(vea_bp)
    app.register_blueprint(detection_eng_bp)
    app.register_blueprint(campaigns_bp)
    app.register_blueprint(daily_briefing_bp)
    app.register_blueprint(threat_landscape_bp)
    app.register_blueprint(api_bp)
    app.register_blueprint(api_v1_bp)
    app.register_blueprint(community_bp)
    app.register_blueprint(collection_sources_bp)
    app.register_blueprint(pipeline_bp)
    app.register_blueprint(setup_wizard_bp)

    def _wants_json() -> bool:
        if request.path.startswith("/api/"):
            return True
        best = request.accept_mimetypes.best
        if best == "application/json" and (
            request.accept_mimetypes["application/json"]
            >= request.accept_mimetypes["text/html"]
        ):
            return True
        return False

    def _record_misp_error(exc: Exception) -> None:
        details = (
            f"path={request.path}; method={request.method}; "
            f"endpoint={request.endpoint or ''}; error={str(exc)[:900]}"
        )
        try:
            audit.record("error", "misp_connection", details=details)
        except Exception:
            logger.exception("Failed to write misp_connection error to audit log")

    @app.errorhandler(PyMISPError)
    def _handle_pymisp_error(exc):
        logger.warning("MISP connection error on %s: %s", request.path, exc)
        _record_misp_error(exc)
        if _wants_json():
            return jsonify({
                "ok": False,
                "error": "The MISP web app store is currently unreachable. This service is crucial for a functional application. Please retry shortly or verify the MISP web app configuration.",
            }), 503
        return render_template(
            "errors/service_unavailable.html",
            title="MISP web app store unavailable",
            message="The MISP web app store is currently unreachable. It is crucial for a functional application. Please retry shortly or check the MISP web app configuration.",
        ), 503

    @app.errorhandler(RequestException)
    def _handle_request_error(exc):
        logger.warning("Upstream request error on %s: %s", request.path, exc)
        _record_misp_error(exc)
        if _wants_json():
            return jsonify({
                "ok": False,
                "error": "Upstream service is currently unreachable. Please retry shortly.",
            }), 503
        return render_template(
            "errors/service_unavailable.html",
            title="Service unavailable",
            message="An upstream service is currently unreachable. Please retry shortly.",
        ), 503

    # Trust X-Forwarded-For/Proto/Host/Prefix from one upstream proxy (Apache).
    # Run without that proxy, a client can send these headers itself and they
    # are believed, so the app should only listen where the proxy reaches it.
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1, x_prefix=1)

    return app
