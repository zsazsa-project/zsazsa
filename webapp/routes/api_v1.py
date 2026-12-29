"""The zsazsa API, version 1, for other tools to work with zsazsa's records.

A caller signs in with the MISP API key of its own user, in the Authorization
header as MISP takes it, and every MISP call made for it uses that key: MISP
decides what it may see and change, and the audit log names it. Its user has
to be in the organisation of MISP_WEBAPP_KEY, which the records belong to.

Nothing answers unless API_ENABLED is set. Its description, openapi_v1.json,
and a Swagger UI page to try it out are served without a key, as they hold
nothing but the description. API.md documents it.

API_MAX_TLP is the most restrictive TLP it hands out. A product or a collected
event above it is left out of a list and counted, and is not there when it is
asked for. PIRs, GIRs and stakeholders have no TLP and count as TLP:AMBER, and
an RFI at least as that.

It has detection engineering requests (create, list, read and update).
Approval, publishing, delivery, the engineering status, source events and the
linked PIR stay with the web pages. On the same blueprint, the stakeholders are
in api_v1_stakeholders.py, the PIRs and GIRs in api_v1_requirements.py, the
RFIs in api_v1_rfis.py and the other products in api_v1_products.py.
"""

import json
import logging
from pathlib import Path

import requests
from flask import Blueprint, abort, current_app, g, jsonify, render_template, request, url_for
from pymisp import PyMISP
from pymisp.exceptions import PyMISPError
from werkzeug.exceptions import HTTPException

import config
from webapp import audit, misp_session, misp_store
from webapp.models import TLP_LEVELS
from webapp.utils import matching

logger = logging.getLogger(__name__)

bp = Blueprint("api_v1", __name__, url_prefix="/api/v1")

# What a key's role needs to write a record. perm_modify_org because records
# made on the web pages were saved by MISP_WEBAPP_KEY's user, not the caller's;
# perm_tagger because without it the event is created but not tagged as a
# record, and zsazsa never finds it again.
_WRITE_PERMISSIONS = ("perm_add", "perm_modify_org", "perm_tagger")

_PAGE_LIMIT = 100

# The records of these have no TLP, and count as TLP:AMBER, as for the MCP
# server. An RFI has its own TLP as well, which can be stricter.
_AMBER_MODULES = (
    "webapp.routes.api_v1_requirements",
    "webapp.routes.api_v1_rfis",
    "webapp.routes.api_v1_stakeholders",
)

_OPENAPI_FILE = Path(__file__).resolve().parent.parent / "openapi_v1.json"
# Read once, with the code: read on each call, an update offered its new calls
# while zsazsa still ran the code from before it was restarted.
_OPENAPI = json.loads(_OPENAPI_FILE.read_text())

@bp.errorhandler(HTTPException)
def _http_error(exc):
    return _error(exc.code, exc.name.lower().replace(" ", "-"), exc.description)


# A path or a method the API does not have matches no route, so Flask does not
# know it is the API's and only the application's handlers see it.
@bp.app_errorhandler(404)
@bp.app_errorhandler(405)
def _no_such_route(exc):
    return _http_error(exc) if request.path.startswith("/api/v1/") else exc


@bp.errorhandler(PyMISPError)
@bp.errorhandler(requests.RequestException)
def _misp_unreachable(exc):
    logger.warning("API: MISP could not be reached on %s: %s", request.path, exc)
    return _error(503, "service-unavailable", "MISP cannot be reached. Try again shortly.")


# Anything else is a bug in zsazsa. The caller still gets the API's JSON, and
# the log the traceback.
@bp.errorhandler(Exception)
def _unexpected(exc):
    logger.exception("API: %s %s failed", request.method, request.path)
    return _error(500, "internal-server-error", "Something went wrong in zsazsa. Its log has the details.")


def _error(status, code, message):
    return jsonify({"error": {"code": code, "message": message}}), status


@bp.before_request
def _authenticate():
    if not getattr(config, "API_ENABLED", False):
        abort(404)
    if request.endpoint in ("api_v1.openapi", "api_v1.docs"):
        return
    key = request.headers.get("Authorization", "").strip()
    if not key:
        abort(401, "Send the MISP API key of your user in the Authorization header.")
    # MISP out of reach raises, and _misp_unreachable answers it.
    user = misp_session.key_user(key)
    if user is None:
        abort(401, "MISP does not accept this key.")
    records_org = misp_session.records_org_id()
    if records_org is None:
        abort(503, "zsazsa cannot check your organisation at the moment.")
    if str(user.get("org_id")) != records_org:
        abort(403, "The key's user is not in the organisation zsazsa's records belong to.")
    # As the MISP session would have it, so the audit log and the creator of a
    # request name the caller, and every store call is made with its key.
    g.misp_user = user
    g._webapp_misp = PyMISP(config.MISP_WEBAPP_URL, key, config.MISP_WEBAPP_VERIFYCERT,
                            timeout=misp_store.HTTP_TIMEOUT)
    if current_app.view_functions[request.endpoint].__module__ in _AMBER_MODULES and not handed_out("amber"):
        abort(403, f"PIRs, GIRs, RFIs and stakeholders count as TLP:AMBER, which is above the "
                   f"TLP:{tlp_ceiling().upper()} the API hands out.")


def tlp_ceiling():
    """The most restrictive TLP the API hands out, from API_MAX_TLP. A value
    that names no TLP level fails closed, to clear."""
    return misp_store._tlp_level(getattr(config, "API_MAX_TLP", "amber+strict")) or "clear"


def handed_out(tlp):
    """Whether a record of this TLP may leave the API. One that names no level counts as red."""
    return misp_store._tlp_cleared(tlp_ceiling(), tlp)


def _refuse_unless_can_write():
    role = g.misp_user["Role"]
    missing = [perm for perm in _WRITE_PERMISSIONS if not misp_session._role_grants(role, perm)]
    if missing:
        abort(403, f"The key's role lacks {', '.join(missing)}.")
    if misp_store.key_is_read_only(role, misp_store._misp().misp_instance_version):
        abort(403, "The key is read-only.")


# ── Detection engineering request fields ─────────────────────────────────────

def _text(name, value):
    if not isinstance(value, str):
        abort(422, f"{name} has to be a string.")
    return value.strip()


def _text_list(name, value):
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        abort(422, f"{name} has to be a list of strings.")
    entries = [v.strip() for v in value if v.strip()]
    # Stored a line each, so one with a line break would come back as two.
    if any(len(entry.splitlines()) > 1 for entry in entries):
        abort(422, f"{name}: an entry cannot hold a line break; make each line an entry of its own.")
    return entries


def _one_of(choices):
    def parse(name, value):
        value = _text(name, value)
        if value not in choices:
            abort(422, f"{name} has to be one of: {', '.join(choices)}.")
        return value
    return parse


def _techniques(name, value):
    """Techniques as the web form stores them, "Windows Management
    Instrumentation - T1047", from that or from the bare ID."""
    entries = _text_list(name, value)
    if not entries:
        return []
    galaxy = misp_store.galaxy_mitre_attack_patterns()
    # Empty when MISP could not be asked for it, which is no fault of the caller's.
    if not galaxy:
        abort(503, "zsazsa cannot read the MITRE ATT&CK techniques at the moment. Try again shortly.")
    # The tactics in it have no T id, so they are only found by their value.
    by_id = {misp_store.technique_id(t): t for t in galaxy if misp_store.technique_id(t)}
    techniques = []
    for given in entries:
        technique = given if given in galaxy else by_id.get(given.upper())
        if technique is None:
            abort(422, f"{name}: {given} is not a MITRE ATT&CK technique.")
        techniques.append(technique)
    return list(dict.fromkeys(techniques))


def _cve_ids(name, value):
    return list(dict.fromkeys(c.upper() for c in _text_list(name, value)))


def _audience(name, value):
    return ", ".join(dict.fromkeys(_text_list(name, value)))


# The fields a caller sets, and how each is read into what create_der() and
# change_der() take. What the values may be is checked afterwards, by
# der_field_errors() as for the web form. The rule and its format are set when
# a request is made; after that only the detail page changes them, which checks
# the rule with Rulezet.
_FIELDS = {
    "title": _text,
    "technique": _techniques,
    "cve_ids": _cve_ids,
    "hypothesis": _text,
    "log_sources": _text_list,
    "expected_output": _text,
    "existing_coverage": _text_list,
    "test_cases": _text_list,
    "priority": _text,
    "tlp": _text,
    "audience": _audience,
    "author": _text,
    "review_state": _one_of((misp_store.DER_REVIEW_DRAFT, misp_store.DER_REVIEW_PENDING)),
}
_CREATE_ONLY_FIELDS = {
    "format": _text,
    "draft_rule": _text,
}
# The filters of the list and the values they take, as its page in zsazsa
# offers them. misp_store.product_filters() matches them for both.
_DER_FILTERS = {
    "review_state": misp_store.DER_REVIEW_STATES,
    "status": misp_store.DER_STATUSES,
    "priority": misp_store.DER_PRIORITIES,
    "tlp": TLP_LEVELS,
    "audience": misp_store.STAKEHOLDER_ROLES,
}


def _read_body(readers, create_only=()):
    """The fields of the JSON body, each read by its reader in ``readers``. A
    refusal of a field in ``create_only`` says when it can be set."""
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        abort(400, "The body has to be a JSON object.")
    for name in body:
        if name not in readers:
            abort(422, f"{name} cannot be set{' after creation' if name in create_only else ''}.")
    return {name: readers[name](name, value) for name, value in body.items()}


def _fields(creating):
    """The fields of the JSON body, read as create_der() and change_der() take them."""
    fields = _read_body({**_FIELDS, **_CREATE_ONLY_FIELDS} if creating else _FIELDS, _CREATE_ONLY_FIELDS)
    errors = misp_store.der_field_errors(fields)
    if errors:
        abort(422, " ".join(errors))
    return fields


def _iso(moment):
    return moment.isoformat() if moment else None


def _audience_list(product):
    return [role for role in product.audience.split(", ") if role]


def _product_json(product, **fields):
    """What the API returns of every product, with the fields of its type."""
    return {"uuid": product.uuid, **fields, "title": product.title, "review_state": product.review_state,
            "tlp": product.tlp, "creator": product.creator, "approved_by": product.approved_by,
            "published": product.published, "published_at": _iso(product.published_at),
            "created_at": _iso(product.created_at), "misp_url": product.misp_url}


def _der_json(der):
    return _product_json(
        der, der_id=der.der_id, technique=der.technique,
        technique_ids=[misp_store.technique_id(t) for t in der.technique if misp_store.technique_id(t)],
        cve_ids=der.cve_ids, hypothesis=der.hypothesis, log_sources=der.log_sources,
        expected_output=der.expected_output, existing_coverage=der.existing_coverage, test_cases=der.test_cases,
        format=der.format, draft_rule=der.draft_rule, priority=der.priority, audience=_audience_list(der),
        author=der.author, status=der.status, rejection_reason=der.rejection_reason,
        source_event_uuids=der.source_event_uuids, linked_pir_uuid=der.linked_pir_uuid)


def _as_stored(uuid, der_id):
    """The request as MISP has it after a write. The write went through, so a
    failed read is not an error: the caller gets what it needs to ask again."""
    der = misp_store.get_der(uuid)
    return _der_json(der) if der else {"uuid": uuid, "der_id": der_id}


def _listed(name, list_products, filters, as_json):
    """A page of a list, filtered as its page in zsazsa filters it."""
    chosen = _chosen(filters)
    products = matching(_every(name, list_products), misp_store.product_filters(**chosen))
    return _page(name, products, as_json, tlp=lambda product: product.tlp)


def _chosen(filters):
    """The filters the query gives, each one of the values it can have."""
    return {f: _one_of(choices)(f, request.args[f]) for f, choices in filters.items() if request.args.get(f)}


def _every(name, list_records):
    """Every record of a type, or a 503 when MISP could not list them."""
    try:
        return list_records(strict=True)
    except RuntimeError as exc:
        logger.warning("API: could not list the %s: %s", name, exc)
        abort(503, f"MISP could not list the {name}. Try again shortly.")


def _page(name, records, as_json, tlp=None):
    """A page of ``records``. With ``tlp``, which reads the TLP of one, those
    above API_MAX_TLP are left out and counted."""
    page = _positive_int("page", 1)
    limit = min(_positive_int("limit", _PAGE_LIMIT), _PAGE_LIMIT)
    start = (page - 1) * limit
    shown = [r for r in records if handed_out(tlp(r))] if tlp else records
    answer = {name: [as_json(r) for r in shown[start:start + limit]], "page": page, "limit": limit,
              "total": len(shown)}
    if tlp:
        answer["withheld_above_tlp"] = len(records) - len(shown)
    return jsonify(answer)


def _refuse_above_ceiling(tlp, record="a request"):
    if not handed_out(tlp):
        abort(422, f"tlp: the API hands out up to TLP:{tlp_ceiling().upper()}, so {record} cannot be "
                   f"TLP:{tlp.upper()} through it.")


def _positive_int(name, default):
    value = request.args.get(name, default)
    try:
        number = int(value)
    except (TypeError, ValueError):
        number = 0
    if number < 1:
        abort(422, f"{name} has to be a whole number of 1 or more.")
    return number


# ── Its description ───────────────────────────────────────────────────────────

@bp.route("/openapi.json")
def openapi():
    # Behind a reverse proxy zsazsa can be served under a path, /zsazsa say.
    return jsonify({**_OPENAPI, "servers": [{"url": f"{request.script_root}/api/v1"}]})


@bp.route("/docs")
def docs():
    return render_template("api_docs.html")


# ── Detection engineering requests ────────────────────────────────────────────

@bp.route("/detection-engineering/requests", methods=["POST"])
def create_request():
    _refuse_unless_can_write()
    data = _fields(creating=True)
    if not data.get("title"):
        abort(422, "title is required.")
    _refuse_above_ceiling(data.get("tlp", "amber"))
    try:
        uuid, der_id = misp_store.create_der(data)
    except RuntimeError as exc:
        abort(502, f"MISP did not take the request: {exc}")
    audit.record("create", "detection_eng", entity_id=uuid, entity_label=der_id, details="api")
    return jsonify(_as_stored(uuid, der_id)), 201, {"Location": url_for(".get_request", uuid=uuid)}


@bp.route("/detection-engineering/requests", methods=["GET"])
def list_requests():
    return _listed("requests", misp_store.list_ders, _DER_FILTERS, _der_json)


@bp.route("/detection-engineering/requests/<uuid:uuid>", methods=["GET"])
def get_request(uuid):
    der = misp_store.get_der(str(uuid))
    # One that is not there and one the key or API_MAX_TLP cannot see are the same to a caller.
    if der is None or not handed_out(der.tlp):
        abort(404, "No such detection engineering request.")
    return jsonify(_der_json(der))


@bp.route("/detection-engineering/requests/<uuid:uuid>", methods=["PATCH"])
def update_request(uuid):
    _refuse_unless_can_write()
    changes = _fields(creating=False)
    if "tlp" in changes:
        _refuse_above_ceiling(changes["tlp"])
    # Sent back to review or to the drafts, a rejected request loses its
    # reason, as it does when it is saved on the edit page.
    if "review_state" in changes:
        changes["rejection_reason"] = ""
    try:
        der = misp_store.change_der(str(uuid), changes, refuse_published=True,
                                    hidden=lambda der: not handed_out(der.tlp))
    except ValueError as exc:
        abort(409, str(exc))
    except RuntimeError as exc:
        abort(502, f"MISP did not take all of the change: {exc}")
    if der is None:
        abort(404, "No such detection engineering request.")
    if changes:
        audit.record("update", "detection_eng", entity_id=der.uuid, entity_label=der.der_id, details="api")
    return jsonify(_der_json(der))
