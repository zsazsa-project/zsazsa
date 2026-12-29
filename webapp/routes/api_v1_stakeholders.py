"""The stakeholders in the API: what their pages in zsazsa do, as calls.

A caller creates, lists, reads, changes, deletes and exports a stakeholder. The
calls are on the blueprint of api_v1.py, which signs the caller in, and follow
the rules of the pages in stakeholders.py: raising a TLP clearance and
switching a product to automated delivery take MISP's publish right, a
notification channel that is switched off keeps its subscribers, and a
stakeholder that owns a PIR, GIR or RFI is not deleted.

Unlike the pages, which only offer what can be chosen, the API checks each
value: a role, organisation, product type or channel has to exist. A value the
stakeholder already has is always accepted.
"""

import threading

from flask import Response, abort, jsonify, url_for

from notifier import dispatcher
from webapp import audit, misp_session, misp_store, org_store
from webapp.models import (
    CONTACT_TYPES,
    STAKEHOLDER_ROLES,
    STAKEHOLDER_TYPES,
    TLP_LEVELS,
    cti_products,
    subscribed_products,
)
from webapp.routes import stakeholders as pages
from webapp.routes.api_v1 import (
    _chosen,
    _every,
    _iso,
    _one_of,
    _page,
    _read_body,
    _refuse_unless_can_write,
    _text,
    _text_list,
    bp,
)
from webapp.routes.api_v1_requirements import _required_line
from webapp.routes.export import stakeholders_markdown
from webapp.utils import matching

# A change reads the stakeholder and writes it back in several MISP calls, so
# two at once would leave a mix of both.
_write_lock = threading.Lock()

_SORT = {"sort": ("name", "role"), "dir": ("asc", "desc")}


# ── Reading the fields ────────────────────────────────────────────────────────

def _contacts(name, value):
    if not isinstance(value, list) or not all(isinstance(entry, dict) for entry in value):
        abort(422, f"{name} has to be a list of objects.")
    contacts = []
    for entry in value:
        if not {"type", "value"} <= set(entry) <= {"type", "value", "preferred"}:
            abort(422, f"{name}: an entry has a type and a value, and can have preferred.")
        preferred = entry.get("preferred", False)
        if not isinstance(preferred, bool):
            abort(422, f"{name}.preferred has to be true or false.")
        contacts.append({"type": _one_of(CONTACT_TYPES)(f"{name}.type", entry["type"]),
                         "value": _required_line(f"{name}.value", entry["value"]),
                         "preferred": preferred})
    if sum(contact["preferred"] for contact in contacts) > 1:
        abort(422, f"{name}: only one can be preferred.")
    # As the form has it: the first one, when none is.
    if contacts and not any(contact["preferred"] for contact in contacts):
        contacts[0]["preferred"] = True
    return contacts


def _scale(name, value):
    if type(value) is not int or not 1 <= value <= 10:
        abort(422, f"{name} has to be a whole number from 1 to 10.")
    return value


def _subscriptions(name, value):
    if not isinstance(value, dict):
        abort(422, f"{name} has to be an object of product types and their delivery.")
    return {product: _one_of(misp_store.SUBSCRIPTION_MODES)(f"{name}.{product}", mode)
            for product, mode in value.items()}


# The fields a caller sets, and how they are read. What they refer to is checked
# afterwards, in _checked().
_FIELDS = {
    "name": _required_line,
    "stakeholder_type": _one_of(STAKEHOLDER_TYPES),
    "role": _text,
    "organization": _text,
    "contacts": _contacts,
    "tlp_clearance": _one_of(TLP_LEVELS),
    "subscriptions": _subscriptions,
    "notification_channels": _text_list,
    "influence": _scale,
    "interest": _scale,
    "engagement_strategy": _text,
    "notes": _text,
}


def _checked(fields, stored):
    """The fields as the store takes them, with what they refer to looked up.
    ``stored`` has the fields of the stakeholder that is changed, and is empty
    for a new one."""
    role, organization = fields.get("role"), fields.get("organization")
    if role and role not in (*STAKEHOLDER_ROLES, stored.get("role")):
        abort(422, f"role: {role} is not a stakeholder role.")
    if organization and organization not in (*_organisation_uuids(), stored.get("organization")):
        abort(422, f"organization: {organization} is not the UUID of a registered organisation.")
    if ("tlp_clearance" in fields and pages.raises_clearance(stored.get("tlp_clearance"), fields["tlp_clearance"])
            and not misp_session.current_user_can_publish()):
        abort(403, misp_session.publish_denied_message("raise a stakeholder's TLP clearance"))
    if "subscriptions" in fields:
        fields.update(_products(fields.pop("subscriptions"), stored))
    if "notification_channels" in fields:
        subscribed = stored.get("notification_channels", [])
        known = {*(c["id"] for c in _enabled_channels()), *subscribed}
        for channel in fields["notification_channels"]:
            if channel not in known:
                abort(422, f"notification_channels: {channel} is not a notification channel that is switched on.")
        fields["notification_channels"] = pages.kept_channels(list(dict.fromkeys(fields["notification_channels"])),
                                                              subscribed)
    return fields


def _products(subscriptions, stored):
    """The subscriptions as the store keeps them. Automated delivery publishes
    with nobody reviewing, so it takes the publish right, as on the form."""
    known = {*cti_products(), *stored.get("products", [])}
    before = stored.get("product_modes", {})
    for product, mode in subscriptions.items():
        if product not in known:
            abort(422, f"subscriptions: {product} is not a product type.")
        if mode == "automated" and before.get(product) != "automated" and not misp_session.current_user_can_publish():
            abort(403, misp_session.publish_denied_message("set a product to automated delivery"))
    return {"products": list(subscriptions), "product_modes": subscriptions}


def _enabled_channels():
    return [c for c in dispatcher.notification_channels() if c.get("id") and c.get("enabled")]


def _organisation_uuids():
    return [o.uuid for o in org_store.list_organisations()]


# ── The records ───────────────────────────────────────────────────────────────

def _data(stakeholder):
    """The stakeholder as the store takes it."""
    return {field: getattr(stakeholder, field) for field in (
        "name", "stakeholder_type", "role", "organization", "contacts", "tlp_clearance", "products",
        "product_modes", "notification_channels", "influence", "interest", "engagement_strategy", "notes")}


def _owned():
    return _every("PIRs, GIRs and RFIs", misp_store.records_owned_by_stakeholders)


def _json(stakeholder, owned, org_map):
    return {
        "uuid": stakeholder.uuid,
        **{field: getattr(stakeholder, field) for field in _FIELDS if field != "subscriptions"},
        "organization_name": org_map.get(stakeholder.organization, stakeholder.organization),
        # Without a product type no longer offered, as the pages show them.
        "subscriptions": {product: stakeholder.product_modes.get(product, misp_store.DEFAULT_SUBSCRIPTION_MODE)
                          for product in subscribed_products(stakeholder)},
        "quadrant": pages.quadrant_for(stakeholder.influence, stakeholder.interest)[1],
        "owns": owned.get(stakeholder.uuid, []),
        "created_at": _iso(stakeholder.created_at),
        "misp_url": stakeholder.misp_url,
    }


def _one_json(stakeholder):
    return _json(stakeholder, _owned(), org_store.org_map())


def _found(uuid):
    stakeholder = misp_store.get_stakeholder(str(uuid))
    # One that is not there and one the key cannot see are the same to a caller.
    if stakeholder is None:
        abort(404, "No such stakeholder.")
    return stakeholder


def _as_stored(uuid, name):
    """The stakeholder as MISP has it after a write. The write went through, so
    a failed read is not an error: the caller gets what it needs to ask again."""
    stakeholder = misp_store.get_stakeholder(uuid)
    return _one_json(stakeholder) if stakeholder else {"uuid": uuid, "name": name}


def _listed():
    """The stakeholders the filters of the query let through, sorted as it asks."""
    everyone = _every("stakeholders", misp_store.list_stakeholders)
    # As on the page, a value a stakeholder has can be chosen too.
    chosen = _chosen({
        "type": STAKEHOLDER_TYPES,
        "organization": [*_organisation_uuids(), *{s.organization for s in everyone if s.organization}],
        "role": [*STAKEHOLDER_ROLES, *{s.role for s in everyone if s.role}],
        "product": cti_products(),
    })
    order = _chosen(_SORT)
    tests = pages.stakeholder_filters(chosen.get("type"), chosen.get("organization"),
                                      chosen.get("role"), chosen.get("product"))
    return pages.sort_stakeholders(matching(everyone, tests), order.get("sort"), order.get("dir"))


# ── The calls ─────────────────────────────────────────────────────────────────

@bp.route("/stakeholders", methods=["POST"])
def create_stakeholder():
    _refuse_unless_can_write()
    fields = _read_body(_FIELDS)
    if "name" not in fields:
        abort(422, "name is required.")
    # The store fills in what is not given: External, TLP:AMBER, an influence and interest of 5.
    data = _checked(fields, {})
    try:
        uuid = misp_store.create_stakeholder(data)
    except RuntimeError as exc:
        abort(502, f"MISP did not take the stakeholder: {exc}")
    audit.record("create", "stakeholder", entity_id=uuid, entity_label=data["name"], details="api")
    return jsonify(_as_stored(uuid, data["name"])), 201, {"Location": url_for(".read_stakeholder", uuid=uuid)}


@bp.route("/stakeholders", methods=["GET"])
def list_stakeholders():
    owned, org_map = _owned(), org_store.org_map()
    return _page("stakeholders", _listed(), lambda s: _json(s, owned, org_map))


@bp.route("/stakeholders/<uuid:uuid>", methods=["GET"])
def read_stakeholder(uuid):
    return jsonify(_one_json(_found(uuid)))


@bp.route("/stakeholders/<uuid:uuid>", methods=["PATCH"])
def change_stakeholder(uuid):
    _refuse_unless_can_write()
    with _write_lock:
        stakeholder = _found(uuid)
        stored = _data(stakeholder)
        fields = _checked(_read_body(_FIELDS), stored)
        if not fields:
            return jsonify(_one_json(stakeholder))
        data = {**stored, **fields}
        try:
            misp_store.update_stakeholder(stakeholder.uuid, data)
        except RuntimeError as exc:
            abort(502, f"MISP did not take all of the change: {exc}")
    audit.record("update", "stakeholder", entity_id=stakeholder.uuid, entity_label=data["name"], details="api")
    return jsonify(_as_stored(stakeholder.uuid, data["name"]))


@bp.route("/stakeholders/<uuid:uuid>", methods=["DELETE"])
def delete_stakeholder(uuid):
    _refuse_unless_can_write()
    with _write_lock:
        stakeholder = _found(uuid)
        try:
            misp_store.delete_stakeholder(stakeholder.uuid)
        except ValueError as exc:
            abort(409, f"{stakeholder.name} cannot be deleted: {exc}.")
        except RuntimeError as exc:
            abort(502, f"MISP did not delete the stakeholder: {exc}")
    audit.record("delete", "stakeholder", entity_id=stakeholder.uuid, entity_label=stakeholder.name, details="api")
    return "", 204


def _markdown(stakeholders):
    pirs = _every("PIRs", misp_store.list_pirs)
    girs = _every("GIRs", misp_store.list_girs)
    return Response(stakeholders_markdown(stakeholders, pirs, girs), mimetype="text/markdown")


@bp.route("/stakeholders/markdown")
def export_stakeholders():
    answer = _markdown(_listed())
    audit.record("export", "stakeholders", details="api")
    return answer


@bp.route("/stakeholders/<uuid:uuid>/markdown")
def export_stakeholder(uuid):
    stakeholder = _found(uuid)
    answer = _markdown([stakeholder])
    audit.record("export", "stakeholder", entity_id=stakeholder.uuid, entity_label=stakeholder.name, details="api")
    return answer


@bp.route("/stakeholders/options")
def stakeholder_options():
    """What the form offers, so a caller can fill in a stakeholder."""
    return jsonify({
        "stakeholder_types": STAKEHOLDER_TYPES,
        "roles": STAKEHOLDER_ROLES,
        "contact_types": CONTACT_TYPES,
        "tlp_levels": TLP_LEVELS,
        "product_types": cti_products(),
        "subscription_modes": misp_store.SUBSCRIPTION_MODES,
        "organisations": [{"uuid": o.uuid, "name": o.name} for o in org_store.list_organisations()],
        "notification_channels": [{"id": c["id"], "name": c.get("name", ""), "type": c.get("type", "")}
                                  for c in _enabled_channels()],
    })
