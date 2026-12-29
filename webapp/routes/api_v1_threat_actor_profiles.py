"""Threat actor profiles in the API: create, change and delete.

The calls are on the blueprint of api_v1.py and store a profile as its form
does, checked by misp_store.tap_field_errors(). A profile is a draft until it
is published on its page, and a published one cannot be changed or deleted.
Publishing, notifying, the notes and the feedback stay with the pages.
"""

from datetime import date

from flask import abort, jsonify, url_for

from webapp import audit, misp_store
from webapp.routes.api_v1 import (
    _audience,
    _read_body,
    _refuse_above_ceiling,
    _refuse_unless_can_write,
    _text,
    _text_list,
    bp,
    handed_out,
)
from webapp.routes.api_v1_products import read_threat_actor_profile
from webapp.routes.api_v1_requirements import _date, _required_line

_LISTS = ("threat_actors", "actor_types", "indicator_feeds", "geographic_scope", "sectors",
          "mitre_attack_techniques", "threat_types", "technology", "vendor", "external_references")

# The fields of the profile form, and how each is read. The id and the creator
# are set by zsazsa.
_FIELDS = {
    **{field: _text for field in misp_store._TAP_FIELDS if field not in ("tap_id", "creator")},
    **{field: _text_list for field in _LISTS},
    "title": _required_line,
    "audience": _audience,
    "review_date": _date,
    "feedback_deadline": _date,
}


def _found(uuid):
    tap = misp_store.get_threat_actor_profile(str(uuid))
    # One that is not there and one the key or API_MAX_TLP cannot see are the same to a caller.
    if tap is None or not handed_out(tap.tlp):
        abort(404, "No such threat actor profile.")
    return tap


def _refuse_published(tap):
    if tap.status == "Published":
        abort(409, f"{tap.tap_id} is published, and a published profile cannot be changed or deleted.")


def _checked(data, current_pir=""):
    """``data`` as the form would store it, or a 422 with what is wrong."""
    errors = misp_store.tap_field_errors(data)
    if errors:
        abort(422, " ".join(errors))
    pir = data.get("linked_pir_uuid")
    if pir and pir not in {p.uuid for p in misp_store.list_selectable_pirs(current_pir)}:
        abort(422, f"linked_pir_uuid: {pir} is not an active PIR.")
    feeds = {feed.uuid for feed in misp_store.list_indicator_feeds()}
    unknown = [uuid for uuid in data.get("indicator_feeds", []) if uuid not in feeds]
    if unknown:
        abort(422, f"indicator_feeds: not an indicator feed: {', '.join(unknown)}.")
    _refuse_above_ceiling(data.get("tlp", "amber"), "a threat actor profile")
    return data


def _stored(tap):
    """The fields of a profile as the form sends them."""
    data = {}
    for field in misp_store._TAP_FIELDS:
        value = getattr(tap, field)
        data[field] = value.isoformat() if isinstance(value, date) else "" if value is None else value
    return data


@bp.route("/threat-actor-profiles", methods=["POST"])
def create_threat_actor_profile():
    _refuse_unless_can_write()
    data = _checked(_read_body(_FIELDS))
    try:
        uuid = misp_store.create_threat_actor_profile(data)
    except RuntimeError as exc:
        abort(502, f"MISP did not take the threat actor profile: {exc}")
    audit.record("create", "threat-actor-profile", entity_id=uuid, entity_label=data["tap_id"], details="api")
    tap = misp_store.get_threat_actor_profile(uuid)
    # The write went through, so a failed read is not an error: the caller gets what it needs to ask again.
    reply = read_threat_actor_profile(uuid) if tap else jsonify({"uuid": uuid, "tap_id": data["tap_id"]})
    return reply, 201, {"Location": url_for(".read_threat_actor_profile", uuid=uuid)}


@bp.route("/threat-actor-profiles/<uuid:uuid>", methods=["PATCH"])
def change_threat_actor_profile(uuid):
    _refuse_unless_can_write()
    tap = _found(uuid)
    _refuse_published(tap)
    changes = _read_body(_FIELDS)
    if changes:
        data = _checked({**_stored(tap), **changes}, tap.linked_pir_uuid)
        try:
            misp_store.update_threat_actor_profile(tap.uuid, data)
        except RuntimeError as exc:
            abort(502, f"MISP did not take the change: {exc}")
        audit.record("update", "threat-actor-profile", entity_id=tap.uuid, entity_label=tap.tap_id,
                     details=f"api; {', '.join(changes)}")
    return read_threat_actor_profile(uuid)


@bp.route("/threat-actor-profiles/<uuid:uuid>", methods=["DELETE"])
def delete_threat_actor_profile(uuid):
    _refuse_unless_can_write()
    tap = _found(uuid)
    _refuse_published(tap)
    try:
        misp_store.delete_threat_actor_profile(tap.uuid)
    except RuntimeError as exc:
        abort(502, f"MISP did not delete the threat actor profile: {exc}")
    audit.record("delete", "threat-actor-profile", entity_id=tap.uuid, entity_label=tap.tap_id, details="api")
    return "", 204
