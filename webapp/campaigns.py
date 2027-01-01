"""Campaign profiles: a set of collected articles and MISP events about the same
activity, with the analyst's assessment of it.

A profile is one event on zsazsa's MISP, with a zsazsa-campaign object for the
profile and a zsazsa-campaign-source object for each source. A source event is
never written to: it keeps its workflow state, so being in a campaign does not
keep an article out of an alert or a briefing, and its relevance here is this
campaign's own. What a source brings is stored with it, so the pages need no
other MISP server. Its indicators are in the collection cache until the profile
is approved, which writes the ones the analyst kept to the event as attributes.

webapp.campaign_sources reads the sources and webapp.campaign_overview sums
them up.
"""

import hashlib
import json
import logging
import re
import threading
from datetime import date, datetime, timezone
from types import SimpleNamespace

from pymisp import MISPAttribute

import config
from analyser import tagger
from webapp import article_events, campaign_overview, collection_cache, misp_session, misp_store
from webapp.campaign_overview import element_key
from webapp.models import STAKEHOLDER_ROLES, TLP_LEVELS

logger = logging.getLogger(__name__)

PRODUCT_NAME = "Campaign profile"
OBJECT = "zsazsa-campaign"
SOURCE_OBJECT = "zsazsa-campaign-source"

DRAFT, PENDING, APPROVED, REJECTED = "draft", "pending-review", "approved", "rejected"
REVIEW_STATES = [DRAFT, PENDING, APPROVED, REJECTED]
# What the activity itself is doing, beside where the profile is in its review.
STATUSES = ["active", "dormant", "concluded"]
CONFIDENCES = ["low", "moderate", "high"]
# How far the analysis is. MISP has it on the event itself, by number.
ANALYSIS = list(article_events.ANALYSIS.values())

_TEXTS = ("title", "status", "tlp", "audience", "author", "review_state", "rejection_reason", "executive_summary",
          "scope_scale", "primary_threat", "current_status", "recommendations", "targeting",
          "attribution_confidence", "linked_pir_uuid", "notes", "creator", "approved_by")
_LISTS = ("attribution", "context", "left_out", "left_out_indicators", "moments", "linked_products", "ai_sections",
          "ai_edited", "dismissed_events")
_NUMBERS = ("revision", "last_source_number")
_FIELDS = ("cp_id", "cve_details", "collections", "analysis", *_TEXTS, *_LISTS, *_NUMBERS)

_SOURCE_TEXTS = ("event_uuid", "source_id", "source_label", "title", "event_date", "published_date",
                 "published_origin", "url", "publisher", "tlp", "source_reliability", "information_credibility",
                 "relevance", "added_by", "added_at", "read_at", "read_error")
_SOURCE_LISTS = ("context", "cves", "observed")
_SOURCE_NUMBERS = ("number", "indicator_count")

# The comment of an indicator attribute, which says what sources it came from.
_SOURCES_COMMENT = re.compile(r"^Campaign sources ([\d, ]+)(?:: (.*))?$", re.DOTALL)

# A profile is read, changed and written back in several MISP calls, as a
# detection engineering request is: zsazsa runs as one process, so a process
# lock keeps two changes from overwriting each other.
_write_lock = threading.RLock()


class CampaignError(ValueError):
    """What the analyst is told when a change to a campaign cannot be made."""


# ── To and from MISP ─────────────────────────────────────────────────────────

def _object(data):
    obj = misp_store._build_obj(OBJECT)
    misp_store._oa(obj, "campaign-id", data.get("cp_id"))
    for field in _TEXTS:
        misp_store._oa(obj, field.replace("_", "-"), data.get(field))
    for field in _LISTS:
        misp_store._oa_json(obj, field.replace("_", "-"), data.get(field))
    for field in _NUMBERS:
        misp_store._oa(obj, field.replace("_", "-"), data.get(field) or "")
    misp_store._oa_json(obj, "cve-details", data.get("cve_details"))
    misp_store._oa_json(obj, "collections", data.get("collections"))
    return obj


def _source_object(data):
    obj = misp_store._build_obj(SOURCE_OBJECT)
    for field in _SOURCE_TEXTS:
        misp_store._oa(obj, field.replace("_", "-"), data.get(field))
    for field in _SOURCE_LISTS:
        misp_store._oa_json(obj, field.replace("_", "-"), data.get(field))
    for field in _SOURCE_NUMBERS:
        misp_store._oa(obj, field.replace("_", "-"), data.get(field) or "")
    misp_store._oa(obj, "capped", "yes" if data.get("capped") else "")
    return obj


def _source_ns(obj):
    def g(field):
        return misp_store._obj_attr(obj, field.replace("_", "-"))

    data = {field: g(field) or "" for field in _SOURCE_TEXTS}
    data.update({field: misp_store._json_list(g(field)) for field in _SOURCE_LISTS})
    data.update({field: misp_store._obj_int(obj, field.replace("_", "-"), 0) for field in _SOURCE_NUMBERS})
    return SimpleNamespace(**data, capped=g("capped") == "yes", object_uuid=obj.uuid)


def _source_objects(event) -> list:
    return [o for o in event.objects if o.name == SOURCE_OBJECT and not getattr(o, "deleted", False)]


def _attributed_to(names, confidence) -> str:
    """The attribution in words. A name can have a comma in it."""
    return "; ".join(names) + (f" ({confidence} confidence)" if names and confidence else "")


def _campaign_ns(event):
    obj = misp_store._get_obj(event, OBJECT)

    def g(field):
        return misp_store._obj_attr(obj, field.replace("_", "-"))

    data = {field: g(field) or "" for field in _TEXTS}
    data["review_state"] = data["review_state"] or DRAFT
    data["tlp"] = data["tlp"] or "amber"
    data["status"] = data["status"] or STATUSES[0]
    data["audience"] = ", ".join(misp_store._audience_roles(data["audience"]))
    data.update({field: misp_store._json_list(g(field)) for field in _LISTS})
    # One name as plain text is from before this was a list.
    data["attribution"] = misp_store._json_list_or_str(g("attribution"))
    data.update({field: misp_store._obj_int(obj, field.replace("_", "-"), 0) for field in _NUMBERS})
    return SimpleNamespace(
        **data, id=event.uuid, uuid=event.uuid, update_number=max(data["revision"] - 1, 0),
        attributed_to=_attributed_to(data["attribution"], data["attribution_confidence"]),
        cp_id=misp_store._obj_attr(obj, "campaign-id") or "",
        analysis=article_events.ANALYSIS.get(int(getattr(event, "analysis", 0) or 0), ANALYSIS[0]),
        cve_details=misp_store._json_dict(misp_store._obj_attr(obj, "cve-details")),
        collections=misp_store._json_dict(misp_store._obj_attr(obj, "collections")),
        sources=sorted((_source_ns(o) for o in _source_objects(event)), key=lambda s: s.number),
        attributes=[a for a in getattr(event, "attributes", []) or [] if not getattr(a, "deleted", False)],
        misp_url=f"{config.MISP_WEBAPP_URL}/events/view/{event.uuid}",
        history_url=f"{config.MISP_WEBAPP_URL}/audit_logs/eventIndex/{event.uuid}",
        published=bool(getattr(event, "published", False)), published_at=misp_store._published_at(event),
        created_at=misp_store._parse_dt(event.date.isoformat() if event.date else None))


def list_campaigns(strict=False) -> list:
    """Every campaign profile, newest first. With ``strict``, a search MISP
    failed raises instead of reading as no profiles."""
    found = [_campaign_ns(e) for e in misp_store._tagged_events(config.TAG_CAMPAIGN, strict=strict)]
    return sorted(found, key=lambda c: c.cp_id, reverse=True)


def _event(uuid):
    event = misp_store._zsazsa_event(uuid, OBJECT, config.TAG_CAMPAIGN)
    if event is None:
        raise CampaignError("This campaign profile is no longer in MISP.")
    return event


def get_campaign(uuid):
    event = misp_store._zsazsa_event(uuid, OBJECT, config.TAG_CAMPAIGN)
    return None if event is None else _campaign_ns(event)


def sync_index() -> None:
    """Bring the collection cache's list of campaign sources in line with MISP."""
    try:
        found = list_campaigns(strict=True)
    except Exception as exc:
        logger.warning("campaigns: could not list the profiles: %s", exc)
        return
    collection_cache.replace_campaign_events([(c.uuid, s.event_uuid, c.title) for c in found for s in c.sources])


def _index(campaign) -> None:
    collection_cache.set_campaign_events(campaign.uuid, campaign.title, [s.event_uuid for s in campaign.sources])


# ── Writing ──────────────────────────────────────────────────────────────────

def tlp_floor(campaign) -> str:
    """The lowest TLP a profile may have: that of its strictest source."""
    return misp_store.strictest_tlp([s.tlp for s in campaign.sources]) if campaign.sources else "clear"


def starting_tlp(sources) -> str:
    """The TLP of a new profile with these sources: that of the strictest, or amber without any."""
    return misp_store.strictest_tlp([s["tlp"] for s in sources]) if sources else "amber"


def _sync_galaxy_tags(misp, event, campaign) -> None:
    """Give the profile's event the galaxy tags of its context elements."""
    wanted = {e["tag"] for group in campaign_overview.context(campaign).values() for e in group if e["tag"]}
    current = {t.name for t in getattr(event, "tags", []) or [] if t.name.startswith("misp-galaxy:")}
    misp_store._change_tags(misp, event.uuid, current - wanted, wanted - current)


def _refuse_locked(campaign) -> None:
    if campaign.review_state == APPROVED:
        raise CampaignError(f"{campaign.cp_id} is approved. Reopen it to change it.")


def _write(event, changes, report=False):
    """Store ``changes`` to the profile read as ``event`` and return it as MISP
    has it now. The TLP never goes below that of the strictest source."""
    misp = misp_store._misp()
    campaign = _campaign_ns(event)
    data = {field: getattr(campaign, field) for field in _FIELDS} | changes
    data["tlp"] = misp_store.strictest_tlp([data["tlp"], tlp_floor(campaign)])
    fresh = None

    def rename():
        # Compared with the event, not with the profile: an earlier save may have changed only one of them.
        if (_info(data["title"]), data["analysis"]) != (event.info, campaign.analysis):
            article_events._update_event(misp, event, "update the campaign profile", info=_info(data["title"]),
                                         analysis=ANALYSIS.index(data["analysis"]))

    def set_state():
        if data["review_state"] != campaign.review_state:
            tagger.set_workflow_state(misp, event, misp_store._WORKFLOW_STATES[data["review_state"]])

    def sync_context():
        nonlocal fresh, campaign
        fresh = misp_store._check(misp.get_event(event.uuid, pythonify=True), "read the campaign profile back")
        campaign = _campaign_ns(fresh)
        _sync_galaxy_tags(misp, fresh, campaign)

    def write_report():
        misp_store._write_product_report(misp, campaign.uuid, campaign.cp_id,
                                         campaign_overview.render_markdown(campaign, indicators(campaign)),
                                         misp_store._product_reports(fresh, "CP-"))

    # The event itself goes first: when MISP refuses that, nothing was changed yet.
    _in_steps([
        ("the title and analysis of its MISP event", rename),
        ("the fields of the profile",
         lambda: misp_store._sync_object_attributes(misp, event, OBJECT, _object(data), PRODUCT_NAME)),
        ("the TLP tag", lambda: misp_store._sync_tlp_tag(misp, event, data["tlp"])),
        ("the review state", set_state),
        ("the context tags", sync_context),
        *([("the report", write_report)] if report else []),
    ])
    _index(campaign)
    return campaign


def _in_steps(steps) -> None:
    """Do the steps of a change, as (what it saves, function), in order. When one
    fails after others were done, the error says what was saved and what was not."""
    names = [name for name, _work in steps]
    for done, (_name, work) in enumerate(steps):
        try:
            work()
        except Exception as exc:
            if not done:
                raise
            raise RuntimeError(f"{exc}. Saved: {', '.join(names[:done])}. "
                               f"Not saved, or only in part: {', '.join(names[done:])}.") from exc


def _info(title: str) -> str:
    return f"[zsazsa:campaign] {title}"


def create(title: str, sources=()):
    """A new draft with these sources, as campaign_sources.from_cache gives them."""
    title = " ".join((title or "").split())
    if not title:
        raise CampaignError("A campaign needs a name.")
    misp = misp_store._misp()
    user = misp_session.current_user_email()
    tlp = starting_tlp(sources)
    event = misp_store._make_event(_info(title), extra_tags=[f"tlp:{tlp}", 'workflow:state="draft"'])
    event.analysis = 0
    result = misp_store._add_event(misp, event, [config.TAG_CAMPAIGN], PRODUCT_NAME)
    uuid = misp_store._event_uuid(result)
    try:
        data = {"cp_id": f"CP-{int(result.id):05d}", "title": title, "tlp": tlp, "status": STATUSES[0],
                "review_state": DRAFT, "author": user, "creator": user}
        misp_store._check(misp.add_object(misp_store._event_ref(result), _object(data)), "add campaign object")
        return add_sources(uuid, sources)[0] if sources else get_campaign(uuid)
    except Exception:
        misp_store._delete_unfinished(misp, uuid, PRODUCT_NAME)
        raise


def add_sources(uuid, sources) -> tuple:
    """Add sources to a profile, leaving out those it has. Returns the profile
    and the sources that were added."""
    with _write_lock:
        event = _event(uuid)
        campaign = _campaign_ns(event)
        _refuse_locked(campaign)
        held = {s.event_uuid for s in campaign.sources}
        number = max([campaign.last_source_number, *(s.number for s in campaign.sources)])
        added, misp = [], misp_store._misp()
        for source in sources:
            if source["event_uuid"] in held:
                continue
            held.add(source["event_uuid"])
            number += 1
            data = {**source, "number": number, "added_by": misp_session.current_user_email(), "added_at": now()}
            misp_store._check(misp.add_object(misp_store._event_ref(event), _source_object(data)),
                              "add campaign source")
            added.append(data)
        if not added:
            return campaign, []
        event = misp_store._check(misp.get_event(uuid, pythonify=True), "read the campaign profile back")
        changes = {"last_source_number": number, "dismissed_events": [
            u for u in campaign.dismissed_events if u not in held]}
        return _write(event, changes), added


def now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M")


def remove_sources(uuid, event_uuids):
    """Take sources out of a profile, passing over those it does not have."""
    with _write_lock:
        event = _event(uuid)
        campaign = _campaign_ns(event)
        _refuse_locked(campaign)
        sources = [s for s in campaign.sources if s.event_uuid in event_uuids]
        if not sources:
            raise CampaignError("None of these sources is in this campaign.")
        misp = misp_store._misp()
        for source in sources:
            misp_store._check(misp.delete_object(source.object_uuid), "remove the campaign source")
            collection_cache.set_campaign_indicators(uuid, source.event_uuid, [])
            event.objects = [o for o in event.objects if o.uuid != source.object_uuid]
        return _write(event, {}), sources


def update_sources(uuid, changes, campaign_changes=None):
    """Change fields of sources, given as {event uuid: {field: value}}. A
    publication date the analyst filled in stays when the source is read."""
    with _write_lock:
        event = _event(uuid)
        _refuse_locked(_campaign_ns(event))
        misp = misp_store._misp()
        for obj in _source_objects(event):
            source = _source_ns(obj)
            new = changes.get(source.event_uuid, {})
            wanted = {**vars(source), **new}
            if "read_at" in new and source.published_origin == "analyst":
                wanted.update(published_date=source.published_date, published_origin="analyst")
            if wanted != vars(source):
                misp_store._update_object(misp, obj, _source_object(wanted), "campaign source")
        event = misp_store._check(misp.get_event(uuid, pythonify=True), "read the campaign profile back")
        return _write(event, campaign_changes or {})


def change_source(uuid, event_uuid, changes):
    """Change what the analyst says of one source."""
    with _write_lock:
        if event_uuid not in {s.event_uuid for s in _campaign_ns(_event(uuid)).sources}:
            raise CampaignError("That source is not in this campaign.")
        return update_sources(uuid, {event_uuid: changes})


def change(uuid, changes, report=False):
    """Change fields of a draft. ``changes`` is a dict, or a function that is
    given the profile as it is now and returns one, for a change that depends
    on what is there."""
    with _write_lock:
        event = _event(uuid)
        campaign = _campaign_ns(event)
        _refuse_locked(campaign)
        wanted = changes(campaign) if callable(changes) else changes
        return _write(event, wanted, report=report) if wanted else campaign


# ── The analyst's additions ──────────────────────────────────────────────────

def add_elements(uuid, kind, elements, ai=False, quote="", source=0):
    """Add context elements, as (value, tag), to the campaign itself, not to a
    source. One the sources name is refused unless it was left out, which
    adding it undoes; of several, those the campaign has are passed over."""
    elements = [(" ".join((value or "").split())[:200], tag) for value, tag in elements]
    elements = [(value, tag) for value, tag in elements if value]
    if kind not in campaign_overview.KIND_LABELS:
        raise CampaignError("That is not a kind of context element.")
    if not elements:
        raise CampaignError("Give the context element a name.")

    def add(campaign):
        has = {e["key"] for e in campaign_overview.context(campaign)[kind]}
        named = {element_key(e["kind"], e["value"]) for s in campaign.sources for e in s.context}
        added, own = set(), []
        for value, tag in elements:
            key = element_key(kind, value)
            if key in has | added:
                continue
            added.add(key)
            if key not in named:
                own.append({"kind": kind, "value": value, "tag": tag, "ai": ai, "quote": quote, "source": source,
                            "by": misp_session.current_user_email(), "at": now()})
        if not added:
            names = ", ".join(value for value, _tag in elements)
            raise CampaignError(f"{names} {'is' if len(elements) == 1 else 'are'} already in the campaign.")
        return {"left_out": [k for k in campaign.left_out if k not in added], "context": campaign.context + own}

    return change(uuid, add)


def add_element(uuid, kind, value, tag="", **read):
    return add_elements(uuid, kind, [(value, tag)], **read)


def drop_element(uuid, key):
    """Take an element out: the analyst's own is removed, one of the sources is
    left out of the campaign and can be put back."""
    def drop(campaign):
        own = [e for e in campaign.context if element_key(e["kind"], e["value"]) != key]
        left_out = campaign.left_out
        if any(element_key(e["kind"], e["value"]) == key for s in campaign.sources for e in s.context):
            left_out = list(dict.fromkeys([*left_out, key]))
        return {"context": own, "left_out": left_out}

    return change(uuid, drop)


def restore_element(uuid, key):
    return change(uuid, lambda c: {"left_out": [k for k in c.left_out if k != key]})


def add_moment(uuid, start, end, text, source=0, ai=False):
    """Add a dated moment of observed activity. A day or a month will do."""
    first, last = campaign_overview.parse_day(start), campaign_overview.parse_day(end or start, end=True)
    text = " ".join((text or "").split())[:300]
    if first is None or last is None:
        raise CampaignError("Give the date as YYYY-MM-DD, or YYYY-MM when only the month is known.")
    if first > date.today():
        raise CampaignError("A moment is activity that was seen, so it cannot start in the future.")
    if last < first:
        raise CampaignError("The end is before the start.")
    if not text:
        raise CampaignError("Say what happened.")
    moment = {"start": start.strip(), "end": (end or "").strip(), "text": text, "source": source, "ai": ai}
    return change(uuid, lambda c: {"moments": sorted(
        [m for m in c.moments if m != moment] + [moment], key=lambda m: m["start"])})


def drop_moment(uuid, start, end, text):
    def drop(campaign):
        left = [m for m in campaign.moments if (m["start"], m["end"], m["text"]) != (start, end, text)]
        if len(left) == len(campaign.moments):
            raise CampaignError("That moment is no longer on the timeline.")
        return {"moments": left}

    return change(uuid, drop)


def field_errors(data) -> list:
    """What is wrong with the fields of the profile form, one message each."""
    errors = []
    if not data.get("title", "").strip():
        errors.append("A campaign needs a name.")
    if data.get("tlp") not in TLP_LEVELS:
        errors.append(f"The TLP has to be one of: {', '.join(TLP_LEVELS)}.")
    if data.get("status") not in STATUSES:
        errors.append(f"The status has to be one of: {', '.join(STATUSES)}.")
    if data.get("analysis") not in ANALYSIS:
        errors.append(f"The analysis has to be one of: {', '.join(ANALYSIS)}.")
    if data.get("attribution_confidence") and data["attribution_confidence"] not in CONFIDENCES:
        errors.append(f"The confidence has to be one of: {', '.join(CONFIDENCES)}, or none.")
    unknown = [r for r in data.get("audience", "").split(", ") if r and r not in STAKEHOLDER_ROLES]
    if unknown:
        errors.append(f"Not a stakeholder role for the audience: {', '.join(unknown)}.")
    return errors


def digest(text) -> str:
    """A part of the profile as the form showed it, short enough for a hidden field."""
    return hashlib.sha256((text or "").encode()).hexdigest()[:16]


def save_profile(uuid, data, opened=None):
    """Store the profile form. A part the analyst left as the form showed it
    keeps what is stored, which the AI may have drafted while the form was open:
    ``opened`` has the digest of each part when it was. An AI draft the analyst
    changed is an edited one, until the part is emptied."""
    opened = opened or {}

    def save(campaign):
        kept = {f: getattr(campaign, f) for f, _label in campaign_overview.PARTS
                if f in data and digest(data[f]) == opened.get(f)}
        wanted = {**data, **kept}
        drafts = [f for f in campaign.ai_sections if wanted.get(f, "") == getattr(campaign, f)]
        edited = [f for f in (*campaign.ai_edited, *campaign.ai_sections) if f not in drafts and wanted.get(f)]
        return {**wanted, "ai_sections": drafts, "ai_edited": list(dict.fromkeys(edited))}

    return change(uuid, save, report=True)


# ── Indicators ───────────────────────────────────────────────────────────────

def indicators(campaign) -> list:
    """The indicators of a profile, one row per value. They come from the
    collection cache, and from the profile's own event when the cache has lost
    them and the profile was approved before."""
    rows = collection_cache.get_campaign_indicators(campaign.uuid)
    if not rows and any(s.indicator_count for s in campaign.sources):
        rows = _stored_rows(campaign)
    return campaign_overview.merged_indicators(campaign, rows)


def _stored_rows(campaign) -> list:
    by_number = {s.number: s.event_uuid for s in campaign.sources}
    rows = []
    for attribute in campaign.attributes:
        match = _SOURCES_COMMENT.match(getattr(attribute, "comment", "") or "")
        if not match or attribute.type == "vulnerability":
            continue
        for number in match.group(1).split(","):
            if number.strip().isdigit() and int(number) in by_number:
                rows.append({"event_uuid": by_number[int(number)], "type": attribute.type, "value": attribute.value,
                             "to_ids": bool(attribute.to_ids), "origin": "attribute", "comment": match.group(2) or ""})
    return rows


def unread_sources(campaign) -> list:
    """The sources whose indicators are not at hand: never read, or lost with
    the cache. Their stored count says they had some."""
    held = {r["event_uuid"] for r in collection_cache.get_campaign_indicators(campaign.uuid)}
    return [s for s in campaign.sources if not s.read_at or (s.indicator_count and s.event_uuid not in held)]


def _write_indicators(misp, event, campaign) -> int:
    """Make the attributes of the profile's event the indicators the analyst
    kept and the CVEs of the sources. Returns how many MISP refused."""
    def key(type_, value):
        return type_, value.lower()  # MISP stores a hash or a domain in lower case

    def comment(numbers, text):
        return f"Campaign sources {', '.join(map(str, numbers))}" + (f": {text}" if text else "")

    wanted = {key(i["type"], i["value"]): (i["value"], i["to_ids"], comment(i["sources"], i["comment"]))
              for i in campaign_overview.kept(indicators(campaign))}
    wanted |= {key("vulnerability", v["cve"]): (v["cve"], False, comment(v["sources"], v["title"]))
               for v in campaign_overview.vulnerabilities(campaign)}

    for attribute in campaign.attributes:
        found = wanted.pop(key(attribute.type, str(attribute.value)), None)
        if not _SOURCES_COMMENT.match(getattr(attribute, "comment", "") or ""):
            continue  # added in MISP by hand, so it stays as it is
        if found is None:
            misp_store._delete_attribute(misp, attribute.uuid, "remove a campaign indicator")
        elif (bool(attribute.to_ids), attribute.comment) != found[1:]:
            _value, attribute.to_ids, attribute.comment = found
            misp_store._check(misp.update_attribute(attribute), "update a campaign indicator")
    new, refused = [], 0
    for (type_, _key), (value, to_ids, text) in wanted.items():
        attribute = MISPAttribute()
        try:
            attribute.from_dict(type=type_, value=value, to_ids=to_ids, comment=text)
            new.append(attribute)
        except Exception as exc:
            refused += 1
            logger.warning("campaigns: an indicator of %s is not one MISP takes: %s", campaign.cp_id, exc)
    for start in range(0, len(new), 200):
        batch = new[start:start + 200]
        answer = misp.add_attribute(event, batch, break_on_duplicate=False)
        errors = answer.get("errors") if isinstance(answer, dict) else None
        if errors:
            stored = answer.get("Attribute", answer.get("attributes")) or []
            stored = [stored] if isinstance(stored, dict) else stored
            refused += len(batch) - len(stored)
            logger.warning("campaigns: MISP refused indicators of %s: %s", campaign.cp_id, json.dumps(errors)[:1000])
    return refused


# ── The review ───────────────────────────────────────────────────────────────

def submit(uuid):
    return change(uuid, {"review_state": PENDING, "rejection_reason": ""}, report=True)


def reject(uuid, reason=""):
    return change(uuid, {"review_state": REJECTED, "rejection_reason": reason}, report=True)


def to_draft(uuid):
    """Put a profile that waits for review or was rejected back to a draft."""
    return change(uuid, {"review_state": DRAFT}, report=True)


def reopen(uuid):
    """Put an approved profile back to a draft. Approving it again sends it as an update."""
    with _write_lock:
        event = _event(uuid)
        if _campaign_ns(event).review_state != APPROVED:
            raise CampaignError("Only an approved campaign can be reopened.")
        return _write(event, {"review_state": DRAFT, "approved_by": ""}, report=True)


def approval_problem(campaign) -> str:
    """Why a profile cannot be approved as it is, or ""."""
    if campaign.review_state == APPROVED:
        return f"{campaign.cp_id} is already approved. Resend delivers it again."
    if not campaign.audience.strip():
        return "A target audience is required before approving. Select one on the Profile tab first."
    if not campaign.sources:
        return "A campaign needs at least one source before it is approved."
    unread = unread_sources(campaign)
    if unread:
        return (f"The indicators of {len(unread)} source{'s' if len(unread) != 1 else ''} have not been read. "
                "Use Read sources again on the Sources tab first, or remove what cannot be read.")
    return ""


def approve(uuid) -> tuple:
    """Approve a profile and publish its event. Returns the profile, whether
    MISP published it and how many indicators MISP refused."""
    with _write_lock:
        event = _event(uuid)
        campaign = _campaign_ns(event)
        problem = approval_problem(campaign)
        if problem:
            raise CampaignError(problem)
        refused = _write_indicators(misp_store._misp(), event, campaign)
        campaign = _write(event, {"review_state": APPROVED, "approved_by": misp_session.current_user_email(),
                                  "rejection_reason": "", "revision": campaign.revision + 1}, report=True)
    return campaign, misp_store.publish_event(misp_store._misp(), uuid, f"campaign profile {campaign.cp_id}"), refused


def delete(uuid):
    with _write_lock:
        _refuse_locked(_campaign_ns(_event(uuid)))
        misp_store._delete_record(uuid, OBJECT, config.TAG_CAMPAIGN, PRODUCT_NAME)
    collection_cache.forget_campaign(uuid)
