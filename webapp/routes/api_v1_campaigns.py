"""Campaign profiles in the API: create, change, delete, and their sources.

The calls are on the blueprint of api_v1.py and use what the campaign pages
use, webapp.campaigns. A profile is made with a name and the events of Data
collection it starts from, and its indicators are then read in the background,
as on the page. A change can send it for review or back to a draft. Approving,
publishing and delivering it, and the elements, timeline and AI assessment,
stay with the pages. An approved profile cannot be changed or deleted.

A profile is never shared wider than its strictest source, so its TLP can go
up when a source is added, and no call makes it one the API cannot hand out.
One that went above it all the same, through a source read in the background,
comes back from a write without its content.
"""

from functools import partial

from flask import abort, jsonify, url_for

from webapp import audit, campaign_overview, campaign_sources, campaigns, misp_store
from webapp.routes.api_v1 import (
    _audience,
    _every,
    _one_of,
    _read_body,
    _refuse_above_ceiling,
    _refuse_unless_can_write,
    _text,
    _text_list,
    bp,
    handed_out,
)
from webapp.routes.api_v1_products import _campaign_detail
from webapp.routes.api_v1_requirements import _required_line

_PARTS = tuple(field for field, _label in campaign_overview.PARTS)

# The fields of the profile form, and how each is read. campaigns.field_errors()
# then checks them as it does for the form.
_FIELDS = {
    "title": _required_line,
    "status": _text,
    "analysis": _text,
    "tlp": _text,
    "audience": _audience,
    "attribution": _text_list,
    "attribution_confidence": _text,
    "linked_pir_uuid": _text,
    "author": _text,
    "notes": _text,
    **{part: _text for part in _PARTS},
    # Approving and rejecting are done on the page.
    "review_state": _one_of([campaigns.DRAFT, campaigns.PENDING]),
}


def _sources(name, value):
    """The events of Data collection, each by its uuid and the id of its collection source."""
    if not isinstance(value, list) or not value or not all(
            isinstance(e, dict) and set(e) == {"event_uuid", "source_id"} for e in value):
        abort(422, f"{name} has to be a list of objects, each with an event_uuid and a source_id.")
    picked = [(_text(f"{name}.event_uuid", e["event_uuid"]), _text(f"{name}.source_id", e["source_id"]))
              for e in value]
    found, unknown = campaign_sources.from_cache(picked)
    if unknown:
        abort(422, f"{name}: not on Data collection: {', '.join(unknown)}.")
    return found


def _found(uuid):
    campaign = campaigns.get_campaign(str(uuid))
    # One that is not there and one the key or API_MAX_TLP cannot see are the same to a caller.
    if campaign is None or not handed_out(campaign.tlp):
        abort(404, "No such campaign profile.")
    return campaign


def _refuse_locked(campaign):
    if campaign.review_state == campaigns.APPROVED:
        abort(409, f"{campaign.cp_id} is approved. Reopen it on its page to change it.")


def _done(work, doing):
    """What ``work`` returns. A rule of campaigns.py that refuses it is a 409,
    MISP refusing it a 502."""
    try:
        return work()
    except campaigns.CampaignError as exc:
        abort(409, str(exc))
    except RuntimeError as exc:
        abort(502, f"MISP did not {doing}: {exc}")


def _profile(campaign, changes):
    """The profile form as save_profile() takes it, with ``changes`` over what is
    stored. The digests keep a part the caller did not change as it is stored,
    which the AI may have drafted since."""
    stored = {field: getattr(campaign, field) for field in _FIELDS if field != "review_state"}
    entered = {**stored, **changes}
    errors = campaigns.field_errors(entered)
    if errors:
        abort(422, " ".join(errors))
    pir = entered["linked_pir_uuid"]
    selectable = partial(misp_store.list_selectable_pirs, campaign.linked_pir_uuid)
    if pir and pir not in {p.uuid for p in _every("PIRs", selectable)}:
        abort(422, f"linked_pir_uuid: {pir} is not an active PIR.")
    return entered, {part: campaigns.digest(getattr(campaign, part)) for part in _PARTS}


def _answer(campaign):
    """The profile as a write left it. Its TLP can have gone up since it was
    looked up, when a source read in the background turned out stricter, and
    then it comes back without its content, as the MCP server does."""
    if not handed_out(campaign.tlp):
        return {"uuid": campaign.uuid, "cp_id": campaign.cp_id, "tlp": campaign.tlp, "withheld_above_tlp": 1}
    return _campaign_detail(campaign)


def _audited(action, campaign, details):
    audit.record(action, "campaign", entity_id=campaign.uuid, entity_label=campaign.cp_id,
                 details=f"api; {details}" if details else "api")


@bp.route("/campaign-profiles", methods=["POST"])
def create_campaign_profile():
    _refuse_unless_can_write()
    body = _read_body({"title": _required_line, "sources": _sources})
    if "title" not in body:
        abort(422, "title is required.")
    sources = body.get("sources", [])
    _refuse_above_ceiling(campaigns.starting_tlp(sources), "a campaign profile")
    campaign = _done(lambda: campaigns.create(body["title"], sources), "take the campaign profile")
    _audited("create", campaign, f"{len(sources)} source(s)" if sources else "")
    if sources:
        campaign_sources.start_reading(campaign, {s["event_uuid"] for s in sources})
    return jsonify(_answer(campaign)), 201, {"Location": url_for(".read_campaign_profile",
                                                                          uuid=campaign.uuid)}


@bp.route("/campaign-profiles/<uuid:uuid>", methods=["PATCH"])
def change_campaign_profile(uuid):
    _refuse_unless_can_write()
    campaign = _found(uuid)
    _refuse_locked(campaign)
    changes = _read_body(_FIELDS)
    review_state = changes.pop("review_state", None)
    if changes:
        entered, opened = _profile(campaign, changes)
        _refuse_above_ceiling(entered["tlp"], "a campaign profile")
        campaign = _done(lambda: campaigns.save_profile(campaign.uuid, entered, opened), "take the change")
    if review_state and review_state != campaign.review_state:
        move = campaigns.submit if review_state == campaigns.PENDING else campaigns.to_draft
        campaign = _done(lambda: move(campaign.uuid), "take the change")
    if changes or review_state:
        _audited("update", campaign, ", ".join([*changes, *(["review_state"] if review_state else [])]))
    return jsonify(_answer(campaign))


@bp.route("/campaign-profiles/<uuid:uuid>", methods=["DELETE"])
def delete_campaign_profile(uuid):
    _refuse_unless_can_write()
    campaign = _found(uuid)
    _refuse_locked(campaign)
    _done(lambda: campaigns.delete(campaign.uuid), "delete the campaign profile")
    _audited("delete", campaign, "")
    return "", 204


@bp.route("/campaign-profiles/<uuid:uuid>/sources", methods=["POST"])
def add_campaign_sources(uuid):
    _refuse_unless_can_write()
    campaign = _found(uuid)
    _refuse_locked(campaign)
    body = _read_body({"sources": _sources})
    if "sources" not in body:
        abort(422, "sources is required.")
    _refuse_above_ceiling(misp_store.strictest_tlp([campaign.tlp, *(s["tlp"] for s in body["sources"])]),
                          "a campaign profile")
    campaign, added = _done(lambda: campaigns.add_sources(campaign.uuid, body["sources"]), "add the sources")
    if added:
        _audited("update", campaign, f"added {len(added)} source(s)")
        campaign_sources.start_reading(campaign, {s["event_uuid"] for s in added})
    return jsonify(_answer(campaign))


@bp.route("/campaign-profiles/<uuid:uuid>/sources/<uuid:event_uuid>", methods=["DELETE"])
def remove_campaign_source(uuid, event_uuid):
    _refuse_unless_can_write()
    campaign = _found(uuid)
    _refuse_locked(campaign)
    if str(event_uuid) not in {s.event_uuid for s in campaign.sources}:
        abort(404, "That event is not a source of this campaign profile.")
    campaign, _ = _done(lambda: campaigns.remove_sources(campaign.uuid, [str(event_uuid)]), "remove the source")
    _audited("update", campaign, f"removed source {event_uuid}")
    return jsonify(_answer(campaign))
