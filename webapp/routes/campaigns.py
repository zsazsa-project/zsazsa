"""Campaign profiles: articles and MISP events about the same activity, brought
together with the analyst's assessment. Sources are added from Data collection,
read by a background job, and the profile is reviewed, approved and delivered
like a flash intel alert. webapp.campaigns has the record."""

import logging
from collections import Counter
from datetime import date
from functools import partial
from types import SimpleNamespace

from flask import Blueprint, Response, flash, jsonify, redirect, render_template, request, url_for

from webapp import (audit, branding, campaign_collections, campaign_overview, campaign_sources, campaigns,
                    collection_cache, misp_session, misp_store, notify_jobs)
from webapp.campaigns import PRODUCT_NAME, CampaignError
from webapp.models import STAKEHOLDER_ROLES, TLP_LEVELS
from webapp.rate_limit import rate_limited
from webapp.utils import (TLP_NAMES, json_body, matching, md_to_html, ordered_counts, review_answer, sort_products,
                          tlp_counts)

logger = logging.getLogger(__name__)
bp = Blueprint("campaigns", __name__, url_prefix="/products/campaigns")

_NOT_FOUND = "Campaign profile not found", 404
# How many indicators the page lists. The exports have all.
_SHOWN_INDICATORS = 500
# One selection on Data collection, so a "select all" does not start reading a
# whole source.
_MAX_ADDED = 100


def _problem(exc, doing) -> str:
    """The message for the analyst of an exception being handled. Anything but a
    CampaignError, which only says what is not allowed, goes to the log too."""
    if not isinstance(exc, CampaignError):
        logger.exception("campaigns: could not %s", doing)
    return str(exc)


def _json_problem(exc, doing):
    why = _problem(exc, doing)
    if isinstance(exc, CampaignError):
        return jsonify({"ok": False, "error": why}), 400
    return jsonify({"ok": False, "error": f"MISP did not take the change: {why}"}), 502


def _changed(id, what, work, tab="campaigns.detail", details=None, anchor=None, **query):
    """Run a change to a campaign, say what came of it and go back to the tab
    it was made on. A change MISP or a rule refuses is a message, not an error."""
    if request.form.get("from") == "overview":
        tab = "campaigns.detail"
    try:
        result = work()
        campaign = result[0] if isinstance(result, tuple) else result
        audit.record("update", "campaign", entity_id=id, entity_label=campaign.cp_id, details=details or what)
        flash(f"{what}.", "success")
    except Exception as exc:
        flash(_problem(exc, f"change {id}"), "warning")
    return redirect(url_for(tab, id=id, _anchor=anchor, **query))


# ── The list ─────────────────────────────────────────────────────────────────

@bp.route("/")
def review():
    state_filter = (request.args.get("state") or "").strip()
    tlp_filter = (request.args.get("tlp") or "").strip()
    audience_filter = (request.args.get("audience") or "").strip()
    status_filter = (request.args.get("status") or "").strip()
    sort, direction = (request.args.get("sort") or "").strip(), (request.args.get("dir") or "asc").strip()
    everything = campaigns.list_campaigns()
    tests = misp_store.product_filters(review_state=state_filter, status=status_filter, tlp=tlp_filter,
                                       audience=audience_filter)
    shown = sort_products(matching(everything, tests), sort, direction)
    figures = {c.uuid: {
        "activity": campaign_overview.activity(c),
        "elements": sum(len(g) for g in campaign_overview.context(c).values()),
        "indicators": len(campaign_overview.kept(campaigns.indicators(c))),
        "cves": len(campaign_overview.vulnerabilities(c)),
        "from": ordered_counts((s.source_label or "Unknown" for s in c.sources), []),
    } for c in shown}
    return render_template(
        "campaigns/review.html", campaigns=shown, figures=figures, parts=campaign_overview.PARTS,
        sort=sort, dir=direction,
        state_filter=state_filter, tlp_filter=tlp_filter, audience_filter=audience_filter, status_filter=status_filter,
        review_states=campaigns.REVIEW_STATES, statuses=campaigns.STATUSES, tlp_choices=TLP_NAMES,
        audience_choices=STAKEHOLDER_ROLES,
        state_counts=ordered_counts((c.review_state for c in matching(everything, tests, skip="review_state")),
                                    campaigns.REVIEW_STATES),
        status_counts=ordered_counts((c.status for c in matching(everything, tests, skip="status")),
                                     campaigns.STATUSES),
        tlp_counts=tlp_counts(matching(everything, tests, skip="tlp")),
        audience_counts=misp_store.audience_counts(matching(everything, tests, skip="audience")),
        can_publish=misp_session.current_user_can_publish())


@bp.route("/new", methods=["POST"])
def new():
    """An empty campaign, to add sources to from Data collection."""
    try:
        campaign = campaigns.create(request.form.get("title", ""))
    except Exception as exc:
        flash(f"Could not make the campaign: {_problem(exc, 'make a campaign')}", "warning")
        return redirect(url_for("campaigns.review"))
    audit.record("create", "campaign", entity_id=campaign.uuid, entity_label=campaign.cp_id)
    flash(f"{campaign.cp_id} is ready. Add its sources from Data collection.", "success")
    return redirect(url_for("campaigns.detail", id=campaign.uuid))


@bp.route("/open")
def open_campaigns():
    """The campaigns sources can be added to, for the picker on Data collection."""
    found = [{"uuid": c.uuid, "title": c.title, "id": c.cp_id, "tlp": c.tlp, "state": c.review_state,
              "sources": len(c.sources)}
             for c in campaigns.list_campaigns(strict=True) if c.review_state != campaigns.APPROVED]
    return jsonify({"ok": True, "campaigns": sorted(found, key=lambda c: c["title"].lower())})


@bp.route("/add", methods=["POST"])
def add():
    """Add events of Data collection to a campaign, or start one with them.

    POST JSON: {"events": [{"uuid", "sourceId"}], "campaign": uuid} or, for a
    new one, {"events": [...], "title": name}. Only events the collection page
    lists can be added: the ids come from the request, and what a source brings
    is read with zsazsa's keys.
    """
    data, err = json_body()
    if err:
        return err
    events = data.get("events")
    if not isinstance(events, list) or not events:
        return jsonify({"ok": False, "error": "No events provided"}), 400
    if len(events) > _MAX_ADDED:
        return jsonify({"ok": False, "error": f"Add at most {_MAX_ADDED} events at a time."}), 400
    picked = [(str(e.get("uuid") or "").strip(), str(e.get("sourceId") or "").strip())
              if isinstance(e, dict) else ("", "") for e in events]
    sources, unknown = campaign_sources.from_cache(picked)
    if not sources:
        return jsonify({"ok": False, "error": "None of these events is on Data collection."}), 400
    uuid, before = str(data.get("campaign") or "").strip(), None
    try:
        if uuid:
            before = campaigns.get_campaign(uuid)
            campaign, added = campaigns.add_sources(uuid, sources)
        else:
            campaign, added = campaigns.create(str(data.get("title") or ""), sources), sources
    except Exception as exc:
        return _json_problem(exc, "add sources to a campaign")
    audit.record("update" if uuid else "create", "campaign", entity_id=campaign.uuid, entity_label=campaign.cp_id,
                 details=f"added {len(added)} source(s)")
    if added:
        campaign_sources.start_reading(campaign, {s["event_uuid"] for s in added})
    return jsonify({"ok": True, "message": _added_message(campaign, before, len(added), len(sources), len(unknown)),
                    "added": len(added), "url": url_for("campaigns.detail", id=campaign.uuid)})


def _added_message(campaign, before, added, picked, unknown) -> str:
    """What came of adding events. ``before`` is the campaign as it was, None
    for one that was started with them."""
    events = f"{added} event{'s' if added != 1 else ''}"
    if not added:
        message = f"Already in {campaign.title}, nothing was added."
    elif before is None:
        message = f"{campaign.title} started with {events}."
    else:
        message = f"{events} added to {campaign.title}."
        if picked > added:
            message += f" {picked - added} already in it."
    if unknown:
        message += f" {unknown} not on Data collection."
    if before is not None and before.tlp != campaign.tlp:
        message += f" The campaign is now TLP:{campaign.tlp.upper()}, as its strictest source is."
    return message


# ── The tabs of a campaign ───────────────────────────────────────────────────

def _page(template, campaign, found, servers=None, **more):
    """Render one tab, with what the banner and every tab need. ``found`` are
    the indicators of the campaign."""
    servers = servers or campaign_collections.servers(campaign)
    return render_template(
        template, campaign=campaign, servers=servers, kept=campaign_overview.kept(found),
        groups=campaign_overview.context(campaign), kinds=campaign_overview.KINDS,
        target_kinds=campaign_overview.TARGET_KINDS,
        activity=campaign_overview.activity(campaign), cves=campaign_overview.vulnerabilities(campaign),
        parts=campaign_overview.PARTS, relevance_levels=campaign_overview.RELEVANCE,
        unread=campaigns.unread_sources(campaign), job=campaign_sources.running_job(campaign.uuid),
        locked=campaign.review_state == campaigns.APPROVED, can_publish=misp_session.current_user_can_publish(),
        tlp_floor=campaigns.tlp_floor(campaign), made_on=campaign_collections.made_on(campaign, servers),
        notify_status=audit.latest_notify_status("campaign", campaign.uuid), **more)


def _boxes(campaign, found, servers) -> dict:
    """What a list with a Collection column needs: the servers, the boxes of a
    row and those that tick all of one kind. ``found`` are all indicators."""
    return {"servers": servers, "slots": partial(campaign_collections.slots, servers),
            "box_states": campaign_collections.box_states(campaign, found, servers)}


@bp.route("/<string:id>")
def detail(id):
    campaign = campaigns.get_campaign(id)
    if campaign is None:
        return _NOT_FOUND
    found = campaigns.indicators(campaign)
    return _page("campaigns/overview.html", campaign, found, tab="overview",
                 contribution=campaign_overview.contribution(campaign, found),
                 types=campaign_overview.indicator_types(campaign_overview.kept(found)),
                 proposals=collection_cache.get_campaign_proposals(id), feedback=misp_store.list_product_feedback(id))


@bp.route("/<string:id>/sources")
def sources(id):
    campaign = campaigns.get_campaign(id)
    if campaign is None:
        return _NOT_FOUND
    by = "publisher" if request.args.get("by") == "publisher" else "collection"
    found, servers = campaigns.indicators(campaign), campaign_collections.servers(campaign)
    locked = campaign.review_state == campaigns.APPROVED
    return _page("campaigns/sources.html", campaign, found, tab="sources", by=by, **_boxes(campaign, found, servers),
                 contribution=campaign_overview.contribution(campaign, found, by),
                 suggestions=[] if locked else campaign_sources.suggestions(campaign))


# What the indicator list can be narrowed to, as (name, label, test).
_INDICATOR_VIEWS = (
    ("", "All", lambda i: not i["left_out"]),
    ("shared", "In two or more sources", lambda i: not i["left_out"] and len(i["sources"]) > 1),
    ("attribute", "MISP attributes", lambda i: not i["left_out"] and "attribute" in i["origins"]),
    ("article", "Read from articles", lambda i: not i["left_out"] and "article" in i["origins"]),
    ("left_out", "Left out", lambda i: i["left_out"]))


def _indicator_listing(found) -> dict:
    """The indicator list as the query string narrows it: to a view, to words,
    and ``without`` the sources that are switched off. An indicator stays as
    long as one of its sources is on."""
    view, words = request.args.get("show", ""), request.args.get("q", "").strip()
    test = next((t for name, _label, t in _INDICATOR_VIEWS if name == view), _INDICATOR_VIEWS[0][2])
    without = {int(n) for n in request.args.get("without", "").split(",") if n.isdecimal()}
    shown = [i for i in found if not without.issuperset(i["sources"])]
    # The rows of a source that is off are sent hidden when all fit, so that
    # switching it on again shows them at once.
    rows = [(i, without.issuperset(i["sources"])) for i in found
            if test(i) and words.lower() in f"{i['value']} {i['shown']} {i['type']} {i['comment']}".lower()]
    total = sum(not off for _i, off in rows)
    if len(rows) > _SHOWN_INDICATORS:
        rows = [row for row in rows if not row[1]][:_SHOWN_INDICATORS]
    without = sorted(without)
    query = {"show": view, "q": words, "without": ",".join(map(str, without))}
    return {"view": view, "words": words, "without": without, "rows": rows, "total": total, "limit": _SHOWN_INDICATORS,
            "query": {key: value for key, value in query.items() if value},
            "views": [(name, label, sum(map(t, shown))) for name, label, t in _INDICATOR_VIEWS],
            "types": campaign_overview.indicator_types(campaign_overview.kept(shown)),
            "per_source": Counter(n for i in campaign_overview.kept(found) for n in i["sources"])}


@bp.route("/<string:id>/evidence")
def evidence(id):
    campaign = campaigns.get_campaign(id)
    if campaign is None:
        return _NOT_FOUND
    found = campaigns.indicators(campaign)
    return _page("campaigns/evidence.html", campaign, found, tab="evidence", listing=_indicator_listing(found),
                 proposals=collection_cache.get_campaign_proposals(id),
                 left_out=campaign_overview.left_out_elements(campaign),
                 **_boxes(campaign, found, campaign_collections.servers(campaign)))


@bp.route("/<string:id>/indicators")
def indicator_list(id):
    """The indicator list of the evidence tab, for a change of what it shows."""
    campaign = campaigns.get_campaign(id)
    if campaign is None:
        return _NOT_FOUND
    found = campaigns.indicators(campaign)
    return render_template("campaigns/_indicator_list.html", campaign=campaign, listing=_indicator_listing(found),
                           locked=campaign.review_state == campaigns.APPROVED,
                           **_boxes(campaign, found, campaign_collections.servers(campaign)))


@bp.route("/galaxy")
def galaxy():
    """What the picker of a context element offers (_picker_js.html)."""
    kind = request.args.get("kind", "")
    if kind not in campaign_overview.KIND_LABELS:
        return jsonify({"ok": False, "error": "That is not a kind of context element."}), 400
    return jsonify({"ok": True, "items": campaign_sources.galaxy_search(kind, request.args.get("q", ""))})


_FORM_TEXTS = ("title", "status", "analysis", "tlp", "author", "attribution_confidence", "linked_pir_uuid", "notes",
               *(field for field, _label in campaign_overview.PARTS))


@bp.route("/<string:id>/profile", methods=["GET", "POST"])
def profile(id):
    entered = None
    if request.method == "POST":
        entered = {field: request.form.get(field, "").replace("\r\n", "\n").strip() for field in _FORM_TEXTS}
        entered["audience"] = ", ".join(request.form.getlist("audience"))
        names = [name.strip() for name in request.form.getlist("attribution") if name.strip()]
        entered["attribution"] = list(dict.fromkeys(names))
        errors = campaigns.field_errors(entered)
        if not errors:
            try:
                opened = {field: request.form.get(f"opened_{field}") for field, _label in campaign_overview.PARTS}
                campaign = campaigns.save_profile(id, entered, opened)
                audit.record("update", "campaign", entity_id=id, entity_label=campaign.cp_id)
                if "build" in request.form:
                    _build_with_ai(campaign)
                else:
                    flash(f"{campaign.cp_id} saved.", "success")
                if campaign.tlp != entered["tlp"]:
                    flash(f"The TLP stays {campaign.tlp.upper()}: a campaign cannot be shared wider than its strictest "
                          "source.", "warning")
                return redirect(url_for("campaigns.profile", id=id))
            except Exception as exc:
                errors = [f"Could not save the campaign: {_problem(exc, f'save {id}')}"]
        for error in errors:
            flash(error, "warning")
    campaign = campaigns.get_campaign(id)
    if campaign is None:
        return _NOT_FOUND
    return _page("campaigns/profile.html", campaign, campaigns.indicators(campaign), tab="profile",
                 tlp_levels=TLP_LEVELS, audiences=misp_store.FIA_AUDIENCES, statuses=campaigns.STATUSES,
                 analysis_states=campaigns.ANALYSIS, confidences=campaigns.CONFIDENCES,
                 values=entered or vars(campaign), pirs=misp_store.list_selectable_pirs(campaign.linked_pir_uuid),
                 opened={field: campaigns.digest(getattr(campaign, field)) for field, _label in campaign_overview.PARTS})


def _build_with_ai(campaign):
    """Start drafting the parts ticked on the form, which was just saved, from
    the sources ticked there."""
    numbers = {int(n) for n in request.form.getlist("source") if n.isdecimal()}
    fields = {f for f in request.form.getlist("part") if f in dict(campaign_overview.PARTS)}
    if not numbers or not fields:
        flash(f"{campaign.cp_id} saved. Tick at least one {'part to write' if numbers else 'source to build from'}.",
              "warning")
        return
    campaign_sources.start(campaign_sources.DRAFT_ACTION, campaign,
                           lambda log: campaign_sources.draft_parts(campaign.uuid, numbers, fields, log),
                           "drafting the profile")


# ── Sources ──────────────────────────────────────────────────────────────────

@bp.route("/<string:id>/read", methods=["POST"])
@rate_limited("campaign_read", limit=20, window_s=60)
def read(id):
    return _start_job(id, campaign_sources.start_reading, "campaigns.sources")


def _start_job(id, start, tab):
    campaign = campaigns.get_campaign(id)
    if campaign is None:
        return _NOT_FOUND
    if campaign.review_state == campaigns.APPROVED:
        flash(f"{campaign.cp_id} is approved. Reopen it to change it.", "warning")
    elif not campaign.sources:
        flash("The campaign has no sources yet.", "warning")
    else:
        start(campaign)
    return redirect(url_for(tab, id=id))


@bp.route("/<string:id>/sources/<string:event_uuid>/relevance", methods=["POST"])
def rate(id, event_uuid):
    """Rate what a source contributes to this campaign. Answers JSON."""
    data, err = json_body()
    if err:
        return err
    relevance = str(data.get("relevance") or "")
    if relevance and relevance not in campaign_overview.RELEVANCE:
        return jsonify({"ok": False, "error": "That is not a relevance."}), 400
    try:
        campaign = campaigns.change_source(id, event_uuid, {"relevance": relevance})
    except Exception as exc:
        return _json_problem(exc, f"rate a source of {id}")
    audit.record("update", "campaign", entity_id=id, entity_label=campaign.cp_id,
                 details=f"source {event_uuid} relevance={relevance or 'none'}")
    return jsonify({"ok": True, "relevance": relevance})


@bp.route("/<string:id>/sources/<string:event_uuid>/published", methods=["POST"])
def set_published(id, event_uuid):
    day = request.form.get("published_date", "").strip()

    def work():
        when = campaign_overview.parse_day(day)
        if day and (len(day) != 10 or when is None or when > date.today()):
            raise CampaignError("Give the publication date as YYYY-MM-DD, not one in the future.")
        return campaigns.change_source(id, event_uuid, {
            "published_date": day, "published_origin": "analyst" if day else ""})

    return _changed(id, "Publication date saved", work, "campaigns.sources")


@bp.route("/<string:id>/sources/remove", methods=["POST"])
def remove_sources(id):
    """Take one source out, or the ones ticked in the list."""
    uuids = request.form.getlist("event_uuid")
    what = "Source removed" if len(uuids) == 1 else f"{len(uuids)} sources removed"
    return _changed(id, f"{what} from the campaign", lambda: campaigns.remove_sources(id, uuids),
                    "campaigns.sources", details=f"removed source {', '.join(uuids)}")


@bp.route("/<string:id>/suggestions/<string:event_uuid>/<any(add, dismiss):action>", methods=["POST"])
def suggestion(id, event_uuid, action):
    def dismissed(campaign):
        return {"dismissed_events": list(dict.fromkeys([*campaign.dismissed_events, event_uuid]))}

    if action == "dismiss":
        return _changed(id, "Suggestion dismissed", lambda: campaigns.change(id, dismissed), "campaigns.sources")

    def work():
        found, _unknown = campaign_sources.from_cache([(event_uuid, request.form.get("source_id", ""))])
        if not found:
            raise CampaignError("That event is no longer on Data collection.")
        campaign, added = campaigns.add_sources(id, found)
        if added:
            campaign_sources.start_reading(campaign, {event_uuid})
        return campaign

    return _changed(id, "Source added to the campaign", work, "campaigns.sources", details=f"added source {event_uuid}")


# ── Context, timeline and indicators ─────────────────────────────────────────

@bp.route("/<string:id>/context/<any(add, remove, restore):action>", methods=["POST"])
def context(id, action):
    key = request.form.get("key", "")
    if action == "remove" and request.headers.get("X-Requested-With") == "XMLHttpRequest":
        return _remove_element(id, key)
    if action == "remove":
        return _changed(id, "Context element taken out", lambda: campaigns.drop_element(id, key),
                        "campaigns.evidence", anchor="context")
    if action == "restore":
        return _changed(id, "Context element put back", lambda: campaigns.restore_element(id, key),
                        "campaigns.evidence", anchor="context")

    kind, values = request.form.get("kind", ""), [v.strip() for v in request.form.getlist("value") if v.strip()]

    def add():
        return campaigns.add_elements(id, kind, [campaign_sources.galaxy_hit(kind, v) or (v, "") for v in values])

    return _changed(id, f"{', '.join(values)} added to the campaign", add, "campaigns.evidence", anchor="context")


def _remove_element(id, key):
    """Take an element out for a page that stays open. Answers with what else on
    the page shows the elements."""
    try:
        campaign = campaigns.drop_element(id, key)
    except Exception as exc:
        return _json_problem(exc, f"change {id}")
    audit.record("update", "campaign", entity_id=id, entity_label=campaign.cp_id, details="Context element taken out")
    found, servers = campaigns.indicators(campaign), campaign_collections.servers(campaign)
    html = render_template("campaigns/_context_changed.html", campaign=campaign, locked=False,
                           kept=campaign_overview.kept(found),
                           groups=campaign_overview.context(campaign), kinds=campaign_overview.KINDS,
                           left_out=campaign_overview.left_out_elements(campaign),
                           contribution=campaign_overview.contribution(campaign, found),
                           **_boxes(campaign, found, servers))
    return jsonify({"ok": True, "html": html})


@bp.route("/<string:id>/moments/<any(add, remove):action>", methods=["POST"])
def moments(id, action):
    start, end, text = (request.form.get(f, "") for f in ("start", "end", "text"))

    def work():
        if action == "remove":
            return campaigns.drop_moment(id, start, end, text)
        return campaigns.add_moment(id, start, end, text)

    what = "Moment removed from the timeline" if action == "remove" else "Moment added to the timeline"
    if request.headers.get("X-Requested-With") == "XMLHttpRequest":
        return _activity_changed(id, what, work)
    return _changed(id, what, work, anchor="activity")


def _activity_changed(id, what, work):
    """Change the moments for a page that stays open. Answers with what shows
    them: the Activity card and the dates in the banner."""
    try:
        campaign = work()
    except Exception as exc:
        return _json_problem(exc, f"change {id}")
    audit.record("update", "campaign", entity_id=id, entity_label=campaign.cp_id, details=what)
    html = render_template("campaigns/_activity_changed.html", campaign=campaign,
                           activity=campaign_overview.activity(campaign),
                           proposals=collection_cache.get_campaign_proposals(id),
                           editable=campaign.review_state != campaigns.APPROVED)
    return jsonify({"ok": True, "html": html})


@bp.route("/<string:id>/proposals/<int:number>/<any(take, dismiss):action>", methods=["POST"])
def proposal(id, number, action):
    found = next((p for p in collection_cache.get_campaign_proposals(id) if p["id"] == number), None)
    in_place = request.headers.get("X-Requested-With") == "XMLHttpRequest"
    if found is None and in_place:
        return jsonify({"ok": False, "error": "That proposal is no longer there."}), 400
    if found is None:
        flash("That proposal is no longer there.", "warning")
        tab = "campaigns.detail" if request.form.get("from") == "overview" else "campaigns.evidence"
        return redirect(url_for(tab, id=id))

    def dismissed(campaign):
        if found["what"] == "moment":
            return {}
        key = campaign_overview.element_key(found["kind"], found["value"])
        if key in {e["key"] for e in campaign_overview.context(campaign)[found["kind"]]}:
            return {}  # in the campaign since it was proposed, so only the proposal goes
        # Left out like an element of a source, so it is not proposed again.
        return {"left_out": list(dict.fromkeys([*campaign.left_out, key]))}

    def work():
        if action == "dismiss":
            campaign = campaigns.change(id, dismissed)
        elif found["what"] == "moment":
            campaign = campaigns.add_moment(id, found["start"], found["end"], found["text"], found["source"], ai=True)
        else:
            campaign = campaigns.add_element(id, found["kind"], found["value"], found["tag"], ai=True,
                                             quote=found["quote"], source=found["source"])
        collection_cache.drop_campaign_proposal(id, number)
        return campaign

    what = "Proposal added to the campaign" if action == "take" else "Proposal dismissed"
    if in_place and found["what"] == "moment":
        return _activity_changed(id, what, work)
    return _changed(id, what, work, "campaigns.evidence", anchor="activity" if found["what"] == "moment" else "context")


@bp.route("/<string:id>/indicators/<any(leave_out, restore):action>", methods=["POST"])
def choose_indicators(id, action):
    values = [v.lower() for v in request.form.getlist("value") if v]

    def choose(campaign):
        if not values:
            raise CampaignError("Tick the indicators first.")
        now = campaign.left_out_indicators
        return {"left_out_indicators": list(dict.fromkeys([*now, *values])) if action == "leave_out"
                else [v for v in now if v.lower() not in values]}

    count = f"{len(values)} indicator{'s' if len(values) != 1 else ''}"
    return _changed(id, f"{count} {'left out of' if action == 'leave_out' else 'put back in'} the campaign",
                    lambda: campaigns.change(id, choose), "campaigns.evidence", anchor="indicators",
                    **{key: request.args[key] for key in ("show", "q", "without") if request.args.get(key)})


@bp.route("/<string:id>/indicators.<any(csv, txt, tsv, json):fmt>")
def download(id, fmt):
    """The indicators kept in the campaign, in the formats of an indicator
    feed. The file name has the TLP, as a value list has no room for it."""
    campaign = campaigns.get_campaign(id)
    if campaign is None:
        return _NOT_FOUND
    by_number = {s.number: s for s in campaign.sources}
    rows = []
    for i in campaign_overview.kept(campaigns.indicators(campaign)):
        for number in i["sources"]:
            s = by_number[number]
            rows.append({"server_label": s.source_label, "event_id": "", "event_uuid": s.event_uuid,
                         "event_title": s.title, "creator_org": s.publisher, "event_date": s.event_date,
                         "attribute_timestamp": "", "type": i["type"], "value": i["value"], "to_ids": i["to_ids"],
                         "tags": [f"tlp:{campaign.tlp}"], "event_url": s.url})
    feed = SimpleNamespace(feed_id=campaign.cp_id, name=campaign.title, tlp=campaign.tlp,
                           description="Indicators of a campaign profile")
    audit.record("export", "campaign", entity_id=id, entity_label=campaign.cp_id, details=f"indicators as {fmt}")
    name = f"{campaign.cp_id}-indicators-tlp-{campaign.tlp.replace('+', '-')}.{fmt}"
    return Response(misp_store.indicator_export(rows, fmt, feed), mimetype=misp_store.INDICATOR_FORMATS[fmt],
                    headers={"Content-Disposition": f'attachment; filename="{name}"',
                             "X-Content-Type-Options": "nosniff"})


# ── MISP collections ─────────────────────────────────────────────────────────

@bp.route("/<string:id>/collections")
def collections(id):
    """The collections of the campaign. The page asks for the card of each
    server on its own, so one that does not answer holds up only its own."""
    campaign = campaigns.get_campaign(id)
    if campaign is None:
        return _NOT_FOUND
    servers = campaign_collections.servers(campaign)
    return _page("campaigns/collections.html", campaign, campaigns.indicators(campaign), tab="collections",
                 servers=servers, states=campaign_collections.STATES,
                 description=campaign_collections.description(campaign, old=False))


def _collection_server(campaign, key):
    return next((s for s in campaign_collections.servers(campaign) if s.key == key), None)


@bp.route("/<string:id>/collections/<string:server_key>")
def collection_card(id, server_key):
    """How the collection on one server stands, which asks that server."""
    campaign = campaigns.get_campaign(id)
    server = _collection_server(campaign, server_key) if campaign else None
    if server is None:
        return "This campaign no longer has sources on that MISP server. Reload the page.", 404
    return render_template(
        "campaigns/_collection_card.html", campaign=campaign, servers=[server], server=server,
        card=campaign_collections.check(campaign, server, campaigns.indicators(campaign)),
        states=campaign_collections.STATES, limit=_SHOWN_INDICATORS,
        job=campaign_collections.running_sync(campaign, server),
        locked=campaign.review_state == campaigns.APPROVED)


@bp.route("/<string:id>/collections/choose", methods=["POST"])
def choose_members(id):
    """Say what goes in the collections, for boxes that were ticked or not.

    POST JSON: {"changes": [{"server", "kind", "key", "on"}]}, without a key
    for everything of that kind. Answers with the boxes that tick all.
    """
    data, err = json_body()
    if err:
        return err
    wanted = data.get("changes")
    if not isinstance(wanted, list) or not wanted or not all(
            isinstance(c, dict) and isinstance(c.get("on"), bool) for c in wanted):
        return jsonify({"ok": False, "error": "No boxes provided"}), 400
    changes = [{"server": str(c.get("server") or ""), "kind": str(c.get("kind") or ""),
                "key": str(c.get("key") or ""), "on": c["on"]} for c in wanted]
    try:
        campaign = campaigns.change(id, lambda now: {"collections": campaign_collections.chosen(now, changes)})
    except Exception as exc:
        return _json_problem(exc, f"choose what is in the collections of {id}")
    audit.record("update", "campaign", entity_id=id, entity_label=campaign.cp_id,
                 details=f"MISP collections: {len(changes)} box(es) changed")
    return jsonify({"ok": True, "boxes": campaign_collections.box_states(
        campaign, campaigns.indicators(campaign), campaign_collections.servers(campaign))})


@bp.route("/<string:id>/collections/<string:server_key>/sync", methods=["POST"])
@rate_limited("campaign_sync", limit=20, window_s=60)
def sync_collection(id, server_key):
    """Make the collection on a server, or bring it up to date. Every analyst
    may, also for an approved campaign: it changes nothing in the profile."""
    campaign = campaigns.get_campaign(id)
    server = _collection_server(campaign, server_key) if campaign else None
    if server is None:
        return jsonify({"ok": False, "error": "This campaign no longer has sources on that MISP server."}), 404
    if server.stopped:
        return jsonify({"ok": False, "error": f"{campaign.cp_id} is TLP:RED, so it stays on zsazsa MISP."}), 400
    return jsonify({"ok": True, "job": campaign_collections.start(campaign, server)["id"]})


# ── The AI ───────────────────────────────────────────────────────────────────

@bp.route("/<string:id>/ai/propose", methods=["POST"])
@rate_limited("campaign_ai", limit=10, window_s=60)
def propose(id):
    return _start_job(id, lambda c: campaign_sources.start(
        campaign_sources.PROPOSE_ACTION, c, lambda log: campaign_sources.propose(id, log),
        "reading the sources for context"), "campaigns.evidence")


# ── Linked products ──────────────────────────────────────────────────────────

@bp.route("/<string:id>/links")
def links(id):
    """The alerts and advisories linked to a campaign and those that share a
    source with it, as the card the overview loads once it is up."""
    campaign = campaigns.get_campaign(id)
    if campaign is None:
        return _NOT_FOUND
    held = {s.event_uuid for s in campaign.sources}
    products = [("Flash intel alert", "flash_intel.detail", p.fia_id, p) for p in misp_store.list_fias()]
    products += [("Vulnerability advisory", "vea.detail", p.vea_id, p) for p in misp_store.list_veas()]
    linked, related, others = [], [], []
    for kind, page, number, p in products:
        shared = len(held & set(p.source_event_uuids or []))
        row = {"kind": kind, "id": number, "uuid": p.uuid, "title": p.title, "state": p.review_state, "tlp": p.tlp,
               "shared": shared, "url": url_for(page, id=p.uuid)}
        (linked if p.uuid in campaign.linked_products else related if shared else others).append(row)
    return render_template("campaigns/_links.html", campaign=campaign, linked=linked, related=related, others=others,
                           locked=campaign.review_state == campaigns.APPROVED)


@bp.route("/<string:id>/links/<any(add, remove):action>", methods=["POST"])
def link(id, action):
    uuid = request.form.get("product", "").strip()

    def change(campaign):
        if action == "remove":
            return {"linked_products": [u for u in campaign.linked_products if u != uuid]}
        if misp_store.get_fia(uuid) is None and misp_store.get_vea(uuid) is None:
            raise CampaignError("Pick a flash intel alert or a vulnerability advisory.")
        return {"linked_products": list(dict.fromkeys([*campaign.linked_products, uuid]))}

    return _changed(id, "Product linked" if action == "add" else "Link removed", lambda: campaigns.change(id, change))


# ── Review and delivery ──────────────────────────────────────────────────────

def _deliver(uuid, preview_url, reason):
    """Build the closure that sends a campaign to its channels. It runs on the
    job thread, so it reads the campaign again, and the caller gives it the
    address of the page: only a request knows it."""
    def deliver(log):
        from notifier import dispatcher

        campaign = campaigns.get_campaign(uuid)
        if campaign is None:
            return False, "the campaign could not be loaded"
        stakeholders = misp_store.eligible_recipients(PRODUCT_NAME, campaign.tlp, campaign.audience)
        markdown = campaign_overview.render_markdown(campaign, campaigns.indicators(campaign), preview_url)
        log(f"{reason}: {len(stakeholders)} eligible recipient(s).")
        return dispatcher.delivery_outcome(dispatcher.send_campaign_profile(campaign, markdown, stakeholders))

    return deliver


def _start_delivery(campaign, reason):
    return notify_jobs.start(
        "notify-campaign", f"{campaign.cp_id} delivery",
        _deliver(campaign.uuid, url_for("campaigns.detail", id=campaign.uuid, _external=True), reason),
        entity_type="campaign", entity_id=campaign.uuid, entity_label=campaign.cp_id,
        user=misp_session.current_user_email())


@bp.route("/<string:id>/recipients")
def recipients_fragment(id):
    """Who gets the campaign. The Profile tab sends the TLP and the audience its
    form has, which may not be saved yet."""
    campaign = campaigns.get_campaign(id)
    if campaign is None:
        return _NOT_FOUND
    tlp, audience = campaign.tlp, campaign.audience
    if "tlp" in request.args:
        tlp, audience = request.args["tlp"], ", ".join(request.args.getlist("audience"))
        if tlp not in TLP_LEVELS:
            return "That is not a TLP level.", 400
    return render_template("_recipients_preview.html", product_label=PRODUCT_NAME, tlp_label=tlp,
                           audience_label=audience,
                           unsaved=(tlp, audience) != (campaign.tlp, campaign.audience),
                           recipients=misp_store.recipient_preview(PRODUCT_NAME, tlp, audience))


@bp.route("/<string:id>/submit", methods=["POST"])
def submit(id):
    return _changed(id, "Submitted for review", lambda: campaigns.submit(id))


@bp.route("/<string:id>/draft", methods=["POST"])
def to_draft(id):
    return _changed(id, "Back to a draft", lambda: campaigns.to_draft(id))


def _reviewed_on(id) -> str:
    """The page a profile was approved or rejected on."""
    if request.form.get("return_to") == "review":
        return url_for("campaigns.review")
    return url_for("campaigns.detail", id=id)


@bp.route("/<string:id>/approve", methods=["POST"])
def approve(id):
    back = _reviewed_on(id)
    campaign = campaigns.get_campaign(id)
    if campaign is None:
        return _NOT_FOUND
    problem = campaigns.approval_problem(campaign)
    if not problem and campaign_sources.running_job(campaign.uuid):
        problem = "A job is still working on this campaign. Approve it when that is done."
    if not problem and not misp_session.current_user_can_publish():
        problem = misp_session.publish_denied_message("approve and publish")
    if problem:
        return review_answer(back, [("warning", problem)])
    try:
        campaign, in_misp, refused = campaigns.approve(id)
    except Exception as exc:
        return review_answer(back, [("warning", f"Could not approve the campaign: {_problem(exc, f'approve {id}')}")])
    messages = [("success", f"{campaign.cp_id} approved and published.")]
    if not in_misp:
        messages.append(("warning", misp_store.MISP_NOT_PUBLISHED))
    if refused:
        messages.append(("warning", f"MISP refused {refused} indicator{'s' if refused != 1 else ''}. "
                                    "The log says why."))
    audit.record_review("publish", "campaign", id, campaign.cp_id)
    try:
        _start_delivery(campaign, "update" if campaign.update_number else "publish")
        messages.append(("info", "Notifications are being sent in the background; the job badge reports the result."))
    except Exception as exc:
        logger.exception("%s was approved, but its delivery did not start", campaign.cp_id)
        messages.append(("warning", f"Its delivery did not start: {exc}. Resend delivers it."))
    return review_answer(back, messages, campaigns.APPROVED, published=misp_store.published_today() if in_misp else "")


@bp.route("/<string:id>/reject", methods=["POST"])
def reject(id):
    back = _reviewed_on(id)
    try:
        campaign = campaigns.reject(id, request.form.get("reason", "").strip())
    except Exception as exc:
        return review_answer(back, [("warning", _problem(exc, f"reject {id}"))])
    audit.record_review("reject", "campaign", id, campaign.cp_id)
    return review_answer(back, [("info", f"{campaign.cp_id} rejected.")], campaigns.REJECTED)


@bp.route("/<string:id>/reopen", methods=["POST"])
def reopen(id):
    """Withdrawing an approval takes the rights giving it does."""
    if not misp_session.current_user_can_publish():
        flash(misp_session.publish_denied_message("reopen an approved campaign"), "warning")
        return redirect(url_for("campaigns.detail", id=id))
    return _changed(id, "Reopened. Approving it again sends it as an update", lambda: campaigns.reopen(id))


@bp.route("/<string:id>/resend", methods=["POST"])
def resend(id):
    campaign = campaigns.get_campaign(id)
    if campaign is None:
        return _NOT_FOUND
    if campaign.review_state != campaigns.APPROVED:
        flash("Only approved campaigns can be resent.", "warning")
    elif not misp_session.current_user_can_publish():
        flash(misp_session.publish_denied_message("resend"), "warning")
    else:
        _start_delivery(campaign, "resend")
        flash(f"{campaign.cp_id} resend started; the job badge reports the result.", "info")
    if request.form.get("next") == "detail":
        return redirect(url_for("campaigns.detail", id=id))
    return redirect(url_for("campaigns.review"))


@bp.route("/<string:id>/delete", methods=["POST"])
def delete(id):
    campaign = campaigns.get_campaign(id)
    if campaign is None:
        return _NOT_FOUND
    try:
        campaigns.delete(id)
    except Exception as exc:
        flash(f"Could not delete the campaign: {_problem(exc, f'delete {id}')}", "warning")
        return redirect(url_for("campaigns.detail", id=id))
    audit.record("delete", "campaign", entity_id=id, entity_label=campaign.cp_id)
    flash(f"{campaign.cp_id} deleted.", "success")
    return redirect(url_for("campaigns.review"))


@bp.route("/<string:id>/feedback", methods=["POST"])
def add_feedback(id):
    campaign = campaigns.get_campaign(id)
    if campaign is None:
        return _NOT_FOUND
    form = request.form
    try:
        in_misp = misp_store.add_product_feedback(
            campaign.uuid, form.get("author", "").strip(), form.get("rating", "").strip(),
            form.get("comment", "").strip(), published=campaign.published)
        audit.record("create", "campaign_feedback", entity_id=id, entity_label=campaign.cp_id)
        flash("Feedback recorded.", "success")
        if not in_misp:
            flash(misp_store.MISP_NOT_PUBLISHED, "warning")
    except Exception as exc:
        logger.warning("feedback on campaign %s failed: %s", id, exc)
        flash(f"Could not record feedback: {exc}", "warning")
    return redirect(url_for("campaigns.detail", id=id))


@bp.route("/<string:id>/pdf")
def pdf(id):
    campaign = campaigns.get_campaign(id)
    if campaign is None:
        return _NOT_FOUND
    found = campaign_overview.kept(campaigns.indicators(campaign))
    html = render_template(
        "campaigns/pdf.html", campaign=campaign, css_url=branding.pdf_css_url(), brand=branding.brand(),
        groups=campaign_overview.context(campaign), kinds=campaign_overview.KINDS,
        activity=campaign_overview.activity(campaign), cves=campaign_overview.vulnerabilities(campaign),
        indicators=found, types=campaign_overview.indicator_types(found),
        parts=[(label, md_to_html(getattr(campaign, field))) for field, label in campaign_overview.PARTS
               if getattr(campaign, field)])
    try:
        pdf_bytes = branding.render_pdf(html)
    except Exception as exc:
        logger.warning("pdf: weasyprint failed for campaign %s: %s", id, exc)
        return "The PDF could not be made.", 500
    return Response(pdf_bytes, mimetype="application/pdf",
                    headers={"Content-Disposition": f'attachment; filename="{campaign.cp_id}.pdf"'})


@bp.route("/<string:id>/make/<any(alert, advisory):what>", methods=["GET"])
def make(id, what):
    """Start a product with the sources of this campaign filled in."""
    campaign = campaigns.get_campaign(id)
    if campaign is None:
        return _NOT_FOUND
    chosen = campaign.sources
    cve = request.args.get("cve", "")
    if cve:
        chosen = [s for s in chosen if cve in s.cves] or chosen
    if not chosen:
        flash("The campaign has no sources yet.", "warning")
        return redirect(url_for("campaigns.detail", id=id))
    tokens = [f"{s.event_uuid}|{s.source_id}" for s in chosen]
    return redirect(url_for("flash_intel.wizard_new" if what == "alert" else "vea.wizard_new", source=tokens))
