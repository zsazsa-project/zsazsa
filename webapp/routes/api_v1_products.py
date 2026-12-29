"""The CTI products in the API, listed and read one by one.

The flash intel alerts, vulnerability advisories, daily threat briefings,
threat actor profiles, campaign profiles and indicator feeds, on the blueprint
of api_v1.py, which signs the caller in. A list has a summary of each product
and filters as the product's page in zsazsa does. A product read on its own
also has what its page shows. Making, approving, publishing and delivering
them stay with the web pages.

One above API_MAX_TLP is left out of its list, and is not there when it is
asked for. An indicator feed comes without its token, which opens its public
URL to anyone who has it.
"""

from datetime import date
from types import SimpleNamespace

from flask import abort, jsonify

from webapp import campaign_overview, campaigns, misp_store
from webapp.models import TLP_LEVELS
from webapp.routes import indicator_feed as feeds
from webapp.routes import threat_actor_profile as profiles
from webapp.routes.api_v1 import (
    _audience_list,
    _chosen,
    _every,
    _iso,
    _listed,
    _page,
    _product_json,
    bp,
    handed_out,
)
from webapp.utils import matching

# The filters of each list and the values they take, as its page in zsazsa
# offers them. misp_store.product_filters() matches them for both.
_FIA_FILTERS = {
    "review_state": misp_store.FIA_REVIEW_STATES,
    "tlp": TLP_LEVELS,
    "audience": misp_store.STAKEHOLDER_ROLES,
}
_VEA_FILTERS = {
    "review_state": misp_store.VEA_REVIEW_STATES,
    "exploitation": misp_store.VEA_EXPLOITATION,
    "tlp": TLP_LEVELS,
    "audience": misp_store.STAKEHOLDER_ROLES,
}
_BRIEFING_FILTERS = {
    "review_state": misp_store.BRIEFING_REVIEW_STATES,
    "tlp": TLP_LEVELS,
}
_TAP_FILTERS = {
    "status": profiles.STATES,
    "tlp": TLP_LEVELS,
    "audience": misp_store.STAKEHOLDER_ROLES,
}
_CAMPAIGN_FILTERS = {
    "review_state": campaigns.REVIEW_STATES,
    "status": campaigns.STATUSES,
    "tlp": TLP_LEVELS,
    "audience": misp_store.STAKEHOLDER_ROLES,
}
# Caching is the feed page's own filter, not one of product_filters().
_FEED_FILTERS = {
    "caching": feeds.CACHING,
    "tlp": TLP_LEVELS,
    "audience": misp_store.STAKEHOLDER_ROLES,
}

# What the page of a product shows beyond the summary in its list.
_FIA_CONTENT = (
    "action_required", "what_happened", "write_up", "likely_impact", "affected_assets", "actor_types",
    "actor_context", "actions_immediate", "actions_near_term", "mitre_techniques", "hunting_hypotheses",
    "detection_rules", "intelligence_gaps", "source_description", "source_reliability", "information_credibility",
    "external_references", "geographic_scope", "sectors", "threat_actors", "threat_types", "technology", "vendor",
    "incident", "campaign", "mitre_attack_techniques", "feedback_deadline", "author", "rejection_reason",
    "source_event_uuids", "linked_pir_uuid", "linked_requirement_uuids",
)
_VEA_CONTENT = (
    "cwe", "affected_product", "affected_versions", "fixed_version", "exposure", "observed_exploitation",
    "exploit_availability", "exploitation_complexity", "threat_actor_interest", "cisa_kev", "worst_case",
    "most_likely", "immediate_actions", "patch_sla_internet", "patch_sla_internal", "target_patch_version",
    "exploitation_indicators", "detection_rules", "references", "source_description", "source_reliability",
    "information_credibility", "feedback_deadline", "author", "rejection_reason", "source_event_uuids",
    "linked_pir_uuid",
)
_BRIEFING_CONTENT = (
    "stories", "also_seen", "escalations", "notes", "detection_rules", "summary_stale", "geographic_scope",
    "sectors", "threat_actors", "threat_types", "technology", "vendor", "incident", "campaign",
    "mitre_attack_techniques", "author", "rejection_reason",
)
_TAP_CONTENT = (
    "synonyms", "actor_types", "suspected_origin", "origin_confidence", "motivation", "sponsorship",
    "capabilities", "mode_of_operation", "infrastructure", "attribution_rationale", "assessment_confidence",
    "source_reliability", "source_credibility", "rec_prevention", "rec_detection", "rec_response", "time_frame",
    "geographic_scope", "sectors", "threat_types", "technology", "vendor", "mitre_attack_techniques",
    "indicator_feeds", "external_references", "notes", "review_date", "feedback_deadline", "author",
    "linked_pir_uuid",
)
_CAMPAIGN_CONTENT = (
    "scope_scale", "primary_threat", "current_status", "recommendations", "targeting", "attribution",
    "attribution_confidence", "moments", "analysis", "update_number", "author", "notes", "rejection_reason",
    "linked_pir_uuid", "linked_products",
)
_CAMPAIGN_SOURCE_FIELDS = (
    "number", "event_uuid", "title", "source_label", "url", "publisher", "event_date", "published_date", "tlp",
    "source_reliability", "information_credibility", "relevance", "indicator_count",
)
_FEED_CONTENT = ("query", "author", "feedback_by", "linked_pir_uuid", "public_url_enabled")


# ── As JSON ───────────────────────────────────────────────────────────────────

def _value(value):
    if isinstance(value, date):
        return value.isoformat()
    # A briefing's stories and a profile's notes.
    if isinstance(value, SimpleNamespace):
        return {name: _value(v) for name, v in vars(value).items() if not name.startswith("_")}
    if isinstance(value, list):
        return [_value(v) for v in value]
    return value


def _content(product, fields):
    return {field: _value(getattr(product, field)) for field in fields}


def _fia_json(fia):
    return _product_json(fia, fia_id=fia.fia_id, summary=fia.summary, audience=_audience_list(fia))


def _vea_json(vea):
    return _product_json(vea, vea_id=vea.vea_id, cve_id=vea.cve_id, cvss=vea.cvss,
                         exploitation=misp_store.vea_exploitation(vea), summary=vea.summary,
                         audience=_audience_list(vea))


def _briefing_json(briefing):
    return _product_json(briefing, date=briefing.date, story_count=briefing.story_count, summary=briefing.summary)


def _tap_json(tap):
    # A profile is a draft or published, without a review.
    return {"uuid": tap.uuid, "tap_id": tap.tap_id, "title": tap.title, "status": tap.status, "tlp": tap.tlp,
            "summary": tap.summary, "threat_actors": tap.threat_actors, "audience": _audience_list(tap),
            "creator": tap.creator, "published": tap.published, "published_at": _iso(tap.published_at),
            "created_at": _iso(tap.created_at), "misp_url": tap.misp_url}


def _campaign_json(campaign):
    return _product_json(campaign, cp_id=campaign.cp_id, status=campaign.status,
                         attributed_to=campaign.attributed_to, executive_summary=campaign.executive_summary,
                         audience=_audience_list(campaign))


def _feed_json(feed):
    return {"uuid": feed.uuid, "feed_id": feed.feed_id, "name": feed.name, "description": feed.description,
            "tlp": feed.tlp, "audience": _audience_list(feed), "caching": feeds.caching_of(feed),
            "creator": feed.creator, "created_at": _iso(feed.created_at), "misp_url": feed.misp_url}


def _campaign_detail(campaign):
    """The profile as its page has it: the elements and indicators the analyst
    left out are not there."""
    return {
        **_campaign_json(campaign),
        **_content(campaign, _CAMPAIGN_CONTENT),
        "sources": [{field: getattr(s, field) for field in _CAMPAIGN_SOURCE_FIELDS} for s in campaign.sources],
        "context": {kind: [{"value": e["value"], "sources": e["sources"]} for e in elements]
                    for kind, elements in campaign_overview.context(campaign).items()},
        "indicators": [{"type": i["type"], "value": i["value"], "to_ids": i["to_ids"], "sources": i["sources"]}
                       for i in campaign_overview.kept(campaigns.indicators(campaign))],
        "vulnerabilities": campaign_overview.vulnerabilities(campaign),
    }


def _read(get, uuid, name, as_json):
    product = get(str(uuid))
    # One that is not there and one the key or API_MAX_TLP cannot see are the same to a caller.
    if product is None or not handed_out(product.tlp):
        abort(404, f"No such {name}.")
    return jsonify(as_json(product))


# ── The calls ─────────────────────────────────────────────────────────────────

@bp.route("/daily-briefings")
def list_daily_briefings():
    return _listed("briefings", misp_store.list_briefings, _BRIEFING_FILTERS, _briefing_json)


@bp.route("/daily-briefings/<uuid:uuid>")
def read_daily_briefing(uuid):
    return _read(misp_store.get_briefing, uuid, "daily briefing",
                 lambda b: {**_briefing_json(b), **_content(b, _BRIEFING_CONTENT)})


@bp.route("/flash-intel-alerts")
def list_flash_intel_alerts():
    return _listed("alerts", misp_store.list_fias, _FIA_FILTERS, _fia_json)


@bp.route("/flash-intel-alerts/<uuid:uuid>")
def read_flash_intel_alert(uuid):
    return _read(misp_store.get_fia, uuid, "flash intel alert",
                 lambda fia: {**_fia_json(fia), **_content(fia, _FIA_CONTENT)})


@bp.route("/vulnerability-advisories")
def list_vulnerability_advisories():
    return _listed("advisories", misp_store.list_veas, _VEA_FILTERS, _vea_json)


@bp.route("/vulnerability-advisories/<uuid:uuid>")
def read_vulnerability_advisory(uuid):
    return _read(misp_store.get_vea, uuid, "vulnerability advisory",
                 lambda vea: {**_vea_json(vea), **_content(vea, _VEA_CONTENT)})


@bp.route("/threat-actor-profiles")
def list_threat_actor_profiles():
    return _listed("profiles", misp_store.list_threat_actor_profiles, _TAP_FILTERS, _tap_json)


@bp.route("/threat-actor-profiles/<uuid:uuid>")
def read_threat_actor_profile(uuid):
    return _read(misp_store.get_threat_actor_profile, uuid, "threat actor profile",
                 lambda tap: {**_tap_json(tap), **_content(tap, _TAP_CONTENT)})


@bp.route("/campaign-profiles")
def list_campaign_profiles():
    return _listed("campaigns", campaigns.list_campaigns, _CAMPAIGN_FILTERS, _campaign_json)


@bp.route("/campaign-profiles/<uuid:uuid>")
def read_campaign_profile(uuid):
    return _read(campaigns.get_campaign, uuid, "campaign profile", _campaign_detail)


@bp.route("/indicator-feeds")
def list_indicator_feeds():
    chosen = _chosen(_FEED_FILTERS)
    caching = chosen.pop("caching", "")
    tests = misp_store.product_filters(**chosen)
    if caching:
        tests["caching"] = lambda feed: feeds.caching_of(feed) == caching
    return _page("feeds", matching(_every("feeds", misp_store.list_indicator_feeds), tests), _feed_json,
                 tlp=lambda feed: feed.tlp)


@bp.route("/indicator-feeds/<uuid:uuid>")
def read_indicator_feed(uuid):
    return _read(misp_store.get_indicator_feed, uuid, "indicator feed",
                 lambda feed: {**_feed_json(feed), **_content(feed, _FEED_CONTENT)})
