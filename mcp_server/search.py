"""Read-only retrieval behind the MCP server: zsazsa's products, the stories it
collected, and what was decided about them.

Nothing here imports MCP, so a page in the web interface could use the same
functions. Everything is read with the keys zsazsa is configured with, as the
web interface reads it, and on the same collection sources as the data
collection page, without its time window. Another MISP server is only read
when its "Analyse its events" is on: that is the administrator's consent to
its text going to a model, which is where an MCP client sends it. The TLP
ceiling is applied here, before a record goes into an answer, and every
answer has a coverage block
saying which sources were searched, which failed, how many records were
withheld and whether the list was cut short.

Article text is found through MISP's event report index: an event search does
not look inside event reports. The index matches one literal string, returns
every match with its full text and ignores limit and page, so a query is
searched on its longest word and the other words are checked here.
"""

import datetime as _dt
import logging
import re
from functools import lru_cache

import config
from pymisp import PyMISP

from analyser import event_state
from core import db
from mcp_server import access
from webapp import collection_cache, misp_store
from webapp.utils import PRODUCT_TAG_PREFIX, product_detail_url, product_type_label, record_title

logger = logging.getLogger(__name__)

DEFAULT_LIMIT = 50
MAX_LIMIT = 250
# Events one MISP search reads, a page at a time. A search that has more than
# this may have missed some, and the answer then says it was cut short.
_PAGE = 1000
_SCAN = 5000
# The product events one search reads, every type together.
_PRODUCT_SCAN = 1000
# How many names of an entity are searched for in titles and article text: the
# name asked for, then the galaxy values and synonyms MISP has for it.
_NAMES_SEARCHED = 10
# Galaxies whose clusters are citations, not actors or malware.
_SKIPPED_GALAXIES = {"references"}
_EXCERPT_CHARS = 300
_FULL_TEXT_CHARS = 60000
_DEFAULT_PERIOD_DAYS = 30
_PERIOD_STORIES = 250
_PERIOD_SUMMARIES = 100
_TOP_SCOPE_VALUES = 15
_EVENT_ID_CHUNK = 200
_UUID_RE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", re.IGNORECASE)
_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)
_WORKFLOW_PREFIX = "workflow:state="
_PRODUCT_SOURCE_PREFIX = 'zsazsa:product="'
# Object fields that are never handed out: an indicator feed's token opens its
# public URL to anyone who has it.
_PRIVATE_FIELDS = {"token", "public-url", "cache-anchor"}
# A briefing keeps each story as a JSON report on its event, besides the
# rendered briefing, which is what get_record returns.
_STORY_REPORT_PREFIX = "[story-"


# ── Input ────────────────────────────────────────────────────────────────────

def _day(value: str, name: str) -> str:
    if not value:
        return ""
    try:
        return _dt.date.fromisoformat(str(value).strip()).isoformat()
    except ValueError:
        raise ValueError(f"{name} must be a date written as YYYY-MM-DD, not {value!r}") from None


def _period(date_from: str, date_to: str) -> tuple[str, str]:
    date_from, date_to = _day(date_from, "date_from"), _day(date_to, "date_to")
    if date_from and date_to and date_from > date_to:
        raise ValueError("date_from is after date_to")
    return date_from, date_to


def _limit(value) -> int:
    try:
        wanted = int(value or DEFAULT_LIMIT)
    except (TypeError, ValueError):
        raise ValueError(f"limit must be a number, not {value!r}") from None
    return max(1, min(wanted, MAX_LIMIT))


def _terms(text: str) -> list[str]:
    """The lower-case words of a query, each once, in order."""
    seen = []
    for word in (text or "").lower().split():
        word = word.strip("\"'.,;:()[]")
        if word and word not in seen:
            seen.append(word)
    return seen


def _cve(value: str) -> str:
    cve = (value or "").strip().upper()
    if cve and not _CVE_RE.match(cve):
        raise ValueError(f"cve must look like CVE-2026-12345, not {value!r}")
    return cve


def _uuid(value: str) -> str:
    found = _UUID_RE.fullmatch((value or "").strip())
    if not found:
        raise ValueError(f"uuid must be a MISP event UUID, not {value!r}")
    return found.group(0).lower()


def _as_list(value) -> list[str]:
    if not value:
        return []
    if isinstance(value, str):
        value = value.split(",")
    return [str(v).strip() for v in value if str(v).strip()]


# ── Shared pieces ────────────────────────────────────────────────────────────

def _coverage(date_from: str = "", date_to: str = "") -> dict:
    return {
        "tlp_ceiling": access.ceiling().upper(),
        "period": {"from": date_from or "any", "to": date_to or "any"},
        "sources_searched": [],
        "sources_failed": [],
        "sources_not_shared": [],
        "withheld_above_tlp_ceiling": 0,
        "truncated": False,
        "notes": [],
    }


def _withhold(cov: dict, key: str) -> None:
    """Count a record left out for its TLP, once however often it comes up."""
    seen = cov.setdefault("_withheld", set())
    if key not in seen:
        seen.add(key)
        cov["withheld_above_tlp_ceiling"] += 1


def _done(cov: dict) -> dict:
    cov.pop("_withheld", None)
    return cov


def _note(cov: dict, text: str) -> None:
    if text not in cov["notes"]:
        cov["notes"].append(text)


def _tag_names(event) -> list[str]:
    return [getattr(t, "name", "") or "" for t in getattr(event, "tags", []) or []]


def _date_kwargs(date_from: str, date_to: str) -> dict:
    return {key: value for key, value in (("date_from", date_from), ("date_to", date_to)) if value}


def _excerpt(text: str, term: str) -> str:
    """A short piece of the text around the first place the term is, or its start."""
    text = " ".join((text or "").split())
    at = text.lower().find((term or "").lower()) if term else -1
    start = max(0, at - _EXCERPT_CHARS // 3) if at >= 0 else 0
    piece = text[start:start + _EXCERPT_CHARS]
    return ("..." if start else "") + piece + ("..." if start + _EXCERPT_CHARS < len(text) else "")


def _capped(text: str) -> dict:
    text = text or ""
    return {"text": text[:_FULL_TEXT_CHARS], "cut_short": len(text) > _FULL_TEXT_CHARS}


def _names_in(text_lower: str, names) -> str:
    """The first of these names that is in the text as a whole word, or ""."""
    for name in names:
        if re.search(rf"(?<!\w){re.escape(name.lower())}(?!\w)", text_lower):
            return name
    return ""


def _phrase_in(text_lower: str, terms: list, whole: bool) -> bool:
    """Whether the text has every one of the words, or with ``whole`` the one
    phrase as a whole word, so that CVE-2026-1234 is not found in CVE-2026-12345."""
    return bool(_names_in(text_lower, terms)) if whole else all(t in text_lower for t in terms)


@lru_cache(maxsize=1)
def _url_app():
    """A bare Flask app with the pages links point at, to build their paths
    without running the web app."""
    from flask import Flask
    from webapp.routes.daily_briefing import bp as daily_briefing_bp
    from webapp.routes.data_collection import bp as data_collection_bp
    from webapp.routes.detection_eng import bp as detection_eng_bp
    from webapp.routes.flash_intel import bp as flash_intel_bp
    from webapp.routes.indicator_feed import bp as indicator_feed_bp
    from webapp.routes.threat_actor_profile import bp as threat_actor_profile_bp
    from webapp.routes.threat_landscape import bp as threat_landscape_bp
    from webapp.routes.vea import bp as vea_bp

    app = Flask("zsazsa-mcp")
    for bp in (data_collection_bp, flash_intel_bp, vea_bp, daily_briefing_bp, threat_landscape_bp,
               indicator_feed_bp, threat_actor_profile_bp, detection_eng_bp):
        app.register_blueprint(bp)
    return app


def _story_path(uuid: str, source_id: str) -> str:
    from flask import url_for
    with _url_app().test_request_context():
        return url_for("data_collection.detail", uuid=uuid, source=source_id)


def _product_path(product_type: str, uuid: str) -> str:
    with _url_app().test_request_context():
        return product_detail_url(product_type, uuid, fallback_url="")


# ── Collection sources ───────────────────────────────────────────────────────

def _story_sources(wanted, cov: dict) -> list[dict]:
    """The collection sources, as the data collection page has them, or the
    ones asked for by id or label, without the other MISP servers whose
    "Analyse its events" is off: those are named in the coverage."""
    sources = collection_cache._build_sources()
    wanted = {w.lower() for w in _as_list(wanted)}
    chosen = sources
    if wanted:
        chosen = [s for s in sources if s["id"].lower() in wanted or (s.get("label") or "").lower() in wanted]
        unknown = wanted - {s["id"].lower() for s in chosen} - {(s.get("label") or "").lower() for s in chosen}
        if unknown:
            known = ", ".join(s["id"] for s in sources) or "none"
            raise ValueError(f"No collection source {', '.join(sorted(unknown))}. The sources are: {known}")
    held = [s["id"] for s in chosen if s["kind"] == "misp" and not s.get("analyse")]
    if held:
        cov["sources_not_shared"] = held
        _note(cov, 'Not searched: MISP servers whose "Analyse its events" is off, so their text may not go to a '
                   "model. Switching it on under Collection sources also lets the analyser read them.")
    return [s for s in chosen if s["id"] not in held]


def _source_client(src: dict):
    if src["kind"] == "scraper":
        return PyMISP(config.MISP_URL, config.MISP_KEY, config.MISP_VERIFYCERT, False,
                      timeout=misp_store.HTTP_TIMEOUT)
    if not src.get("url") or not src.get("api_key"):
        raise RuntimeError("no URL or API key configured")
    return PyMISP(src["url"], src["api_key"], src.get("verify_tls", True), False, timeout=misp_store.HTTP_TIMEOUT)


def _source_url(src: dict) -> str:
    return (config.MISP_URL if src["kind"] == "scraper" else src.get("url") or "").rstrip("/")


def _source_groups(sources: list) -> list[list]:
    """The sources by the MISP server and key they are read with, so that a
    server several sources share, as the manual ones share the webapp MISP, is
    asked once and its events are then sorted to their source."""
    groups = {}
    for src in sources:
        key = config.MISP_KEY if src["kind"] == "scraper" else src.get("api_key")
        groups.setdefault((_source_url(src), key), []).append(src)
    return list(groups.values())


def _group_label(group: list) -> str:
    return ", ".join(src["id"] for src in group)


def _owner(event, group: list):
    """The source of the group the event belongs to, or None."""
    return next((src for src in group if _in_source(event, src)), None)


def _tag_matches(pattern: str, tags_lower: set) -> bool:
    """Whether a tag filter, which may have MISP's % wildcard, matches one of the tags."""
    pattern = pattern.lower()
    if "%" not in pattern:
        return pattern in tags_lower
    regex = re.compile(".*".join(re.escape(part) for part in pattern.split("%")))
    return any(regex.fullmatch(tag) for tag in tags_lower)


def _in_source(event, src: dict) -> bool:
    """Whether an event is one the source collects, by the same rules the
    collection cache reads it with, without their time window."""
    tags = _tag_names(event)
    if src["kind"] == "scraper":
        return config.SCRAPER_MARKER_TAG in tags
    if src["kind"] == "manual":
        return misp_store.TAG_MANUAL_ENTRY in tags and src.get("source_tag") in tags
    if not getattr(event, "published", False):
        return False
    lowered = {t.lower() for t in tags}
    any_of, all_of, none_of = src.get("tags") or [], src.get("tags_and") or [], src.get("tags_not") or []
    if any_of and not any(_tag_matches(t, lowered) for t in any_of):
        return False
    if not all(_tag_matches(t, lowered) for t in all_of):
        return False
    if any(_tag_matches(t, lowered) for t in none_of):
        return False
    org_filter = {o.lower() for o in (src.get("org_filter") or [])}
    return bool(collection_cache.filter_events_by_org([event], src.get("org_filter_type", ""), org_filter))


def _search(client, cov: dict, label: str, **kwargs) -> list:
    """A MISP event search, local tags included, newest first, read a page at a
    time up to _SCAN events."""
    kwargs.setdefault("metadata", True)
    events = []
    for page in range(1, _SCAN // _PAGE + 1):
        result = client.search(controller="events", pythonify=True, excludeLocalTags=False, limit=_PAGE, page=page,
                               order=misp_store.NEWEST_FIRST, **kwargs)
        if isinstance(result, dict):
            raise RuntimeError(collection_cache._search_payload_error(result) or "MISP refused the search")
        result = list(result or [])
        events.extend(result)
        if len(result) < _PAGE:
            return events
    cov["truncated"] = True
    _note(cov, f"{label}: MISP had more matches than the {_SCAN} read, so some may be missing.")
    return events


def _report_hits(client, term: str) -> dict:
    """{event id: [(report name, report text)]} of the live event reports whose
    name or text has the term.

    The term goes in the body: MISP ignores it in a query string and then
    returns every report on the server.
    """
    rows = client.direct_call("eventReports/index", {"value": term})
    if isinstance(rows, dict):
        raise RuntimeError(collection_cache._search_payload_error(rows) or "MISP refused the report search")
    if not isinstance(rows, list):
        raise RuntimeError("MISP did not answer the report search with a list")
    hits = {}
    for row in rows:
        report = row.get("EventReport") if isinstance(row, dict) else None
        if not report or report.get("deleted") in (True, 1, "1"):
            continue
        hits.setdefault(str(report.get("event_id")), []).append((report.get("name") or "", report.get("content") or ""))
    return hits


def _events_by_id(client, cov: dict, label: str, ids, **kwargs) -> list:
    ids = list(ids)
    events = []
    for start in range(0, len(ids), _EVENT_ID_CHUNK):
        events.extend(_search(client, cov, label, eventid=ids[start:start + _EVENT_ID_CHUNK], **kwargs))
    return events


def _text_matches(client, group: list, phrases, dates: dict, cov: dict, whole: bool = False) -> dict:
    """The events of a group of sources whose title, or title and article, have
    every word of one of the phrases, or the phrase as it is when ``whole``, as
    for a name: {uuid: (event, where, excerpt, phrase)}, by the first phrase
    that matches.

    MISP is asked for the longest word of each phrase, as a phrase may be broken
    over lines in an article, and the phrase is checked here with its spacing
    evened out. The events of all the reports found are read in one go.
    """
    label = _group_label(group)
    wanted, reports, events = [], {}, {}
    for phrase in [phrases] if isinstance(phrases, str) else phrases:
        terms = _terms(phrase)
        if not terms:
            continue
        key = max(terms, key=len)
        wanted.append((phrase, [" ".join(phrase.lower().split())] if whole else terms, key))
        for event_id, texts in _report_hits(client, key).items():
            known = reports.setdefault(event_id, [])
            known.extend(t for t in texts if t not in known)
        for event in _search(client, cov, label, eventinfo=f"%{key}%", **dates):
            events.setdefault(event.uuid, event)
    if not wanted:
        return {}
    unread = {event_id for event_id in reports} - {str(e.id) for e in events.values()}
    for event in _events_by_id(client, cov, label, unread, **dates):
        events.setdefault(event.uuid, event)
    found = {}
    for event in events.values():
        if _owner(event, group) is None:
            continue
        title = " ".join((event.info or "").lower().split())
        article = " ".join(" ".join(text.split()) for _name, text in reports.get(str(event.id), []))
        for phrase, terms, key in wanted:
            if _phrase_in(title, terms, whole):
                found[event.uuid] = (event, "title", "", phrase)
            elif _phrase_in(f"{title} {article.lower()}", terms, whole):
                found[event.uuid] = (event, "article text", _excerpt(article, key), phrase)
            else:
                continue
            break
    return found


def _period_events(client, group: list, dates: dict, cov: dict) -> list:
    """The events a group of sources collected in the period, searched with
    their own filters: the manual sources of a server in one search."""
    searches = []
    for src in group:
        if src["kind"] == "scraper":
            wanted = {"tags": [config.SCRAPER_MARKER_TAG]}
        elif src["kind"] == "manual":
            wanted = {"tags": [misp_store.TAG_MANUAL_ENTRY]}
        else:
            wanted = {"published": True}
            tags = collection_cache.partner_tag_filter(client, src)
            if tags:
                wanted["tags"] = tags
        if wanted not in searches:
            searches.append(wanted)
    events = {}
    for wanted in searches:
        for event in _search(client, cov, _group_label(group), **wanted, **dates):
            if _owner(event, group) is not None:
                events.setdefault(event.uuid, event)
    return list(events.values())


# ── Galaxy entities ──────────────────────────────────────────────────────────

def _galaxy_clusters(payload: dict) -> list:
    rows = misp_store._misp().direct_call("galaxy_clusters/restSearch", payload)
    if isinstance(rows, dict):
        rows = rows.get("response", rows)
    if isinstance(rows, dict):
        raise RuntimeError(collection_cache._search_payload_error(rows) or "MISP refused the galaxy search")
    return [row.get("GalaxyCluster", row) for row in rows or [] if isinstance(row, dict)]


def resolve_entity(name: str) -> dict:
    """The MISP galaxy clusters a name is the value or a synonym of, with their
    tags and synonyms, and the names a search for it then looks for."""
    name = (name or "").strip()
    if not name:
        raise ValueError("Give the name of a threat actor, a malware family or a tool.")
    clusters, seen = [], set()
    for payload in ({"value": name}, {"elements": {"synonyms": name}}):
        for gc in _galaxy_clusters(payload):
            if gc.get("uuid") in seen or gc.get("type") in _SKIPPED_GALAXIES or gc.get("deleted") in (True, 1, "1"):
                continue
            seen.add(gc.get("uuid"))
            synonyms = [e.get("value") for e in gc.get("GalaxyElement") or []
                        if e.get("key") == "synonyms" and e.get("value")]
            clusters.append({
                "galaxy": gc.get("type") or "",
                "value": gc.get("value") or "",
                "tag": gc.get("tag_name") or "",
                "uuid": gc.get("uuid") or "",
                "synonyms": synonyms,
                "description": (gc.get("description") or "")[:_EXCERPT_CHARS],
            })
    names = [name]
    for candidate in [c["value"] for c in clusters] + [s for c in clusters for s in c["synonyms"]]:
        # MITRE's values add an id ("APT28 - G0007"), and some galaxies put two
        # names in one value: each part is a name of its own.
        for part in (candidate or "").split(" - "):
            part = part.strip()
            if len(part) > 2 and part.lower() not in {n.lower() for n in names}:
                names.append(part)
    return {
        "name": name,
        "clusters": clusters,
        "tags": sorted({c["tag"] for c in clusters if c["tag"]}),
        "names": names,
        "names_searched": names[:_NAMES_SEARCHED],
        "note": "" if clusters else "MISP has no galaxy cluster with this name or synonym; only the name itself is searched.",
    }


def _entity_matches(client, group: list, entity: dict, dates: dict, cov: dict) -> dict:
    """The events of a group of sources tagged with one of the entity's galaxy clusters,
    or naming it or one of its aliases in the title or article."""
    found = {}
    if entity["tags"]:
        for event in _search(client, cov, _group_label(group), tags=entity["tags"], **dates):
            if _owner(event, group) is not None:
                found[event.uuid] = (event, "galaxy tag", "")
    for uuid, (event, where, excerpt, alias) in _text_matches(client, group, entity["names_searched"], dates, cov,
                                                              whole=True).items():
        if uuid not in found:
            as_alias = "" if alias.lower() == entity["name"].lower() else f", as {alias}"
            found[uuid] = (event, where + as_alias, excerpt)
    return found


def _cve_matches(client, group: list, cve: str, dates: dict, cov: dict) -> dict:
    found = {}
    for event in _search(client, cov, _group_label(group), type_attribute="vulnerability", value=cve, **dates):
        if _owner(event, group) is not None:
            found[event.uuid] = (event, "vulnerability attribute", "")
    for uuid, (event, where, excerpt, _phrase) in _text_matches(client, group, cve, dates, cov, whole=True).items():
        found.setdefault(uuid, (event, where, excerpt))
    return found


# ── Products ─────────────────────────────────────────────────────────────────

def _product_events(dates: dict, cov: dict) -> list:
    """Every product event on the webapp MISP, of every type, newest first."""
    misp = misp_store._misp()
    result = misp.search(controller="events", tags=[f'{PRODUCT_TAG_PREFIX}"%"'], metadata=False, pythonify=True,
                         limit=_PRODUCT_SCAN, page=1, order=misp_store.NEWEST_FIRST, **dates)
    if isinstance(result, dict):
        raise RuntimeError(collection_cache._search_payload_error(result) or "MISP refused the product search")
    result = list(result or [])
    if len(result) >= _PRODUCT_SCAN:
        cov["truncated"] = True
        _note(cov, f"Products: MISP had more than the {_PRODUCT_SCAN} read, so some may be missing.")
    return result


def _product_object(event):
    return next((o for o in getattr(event, "objects", []) or []
                 if (getattr(o, "name", "") or "").startswith("zsazsa-")), None)


def _product_fields(event) -> dict:
    """The fields of a product's zsazsa object, by relation, without the private ones."""
    fields = {}
    obj = _product_object(event)
    for attr in getattr(obj, "attributes", []) or []:
        relation = getattr(attr, "object_relation", "") or ""
        if not relation or relation in _PRIVATE_FIELDS:
            continue
        value = str(attr.value)
        if relation in fields:
            existing = fields[relation]
            fields[relation] = (existing if isinstance(existing, list) else [existing]) + [value]
        else:
            fields[relation] = value
    return fields


def _product_type(tags) -> str:
    for tag in tags:
        if tag.startswith(PRODUCT_TAG_PREFIX):
            return product_type_label(tag.split("=", 1)[1].strip().strip('"'))
    return ""


def _product_reports(event) -> list:
    """A product's own reports: the rendered product, not stakeholder feedback
    or the JSON of a briefing's stories."""
    return [r for r in misp_store.live_reports(event)
            if not (r.name or "").startswith(("feedback", _STORY_REPORT_PREFIX))]


def _product_state(fields: dict, tags) -> str:
    state = fields.get("review-state") or fields.get("status")
    if isinstance(state, list):
        state = state[0]
    return state or next((t.split("=", 1)[1].strip('"') for t in tags if t.startswith(_WORKFLOW_PREFIX)), "")


def _product_summary(event) -> dict:
    tags = _tag_names(event)
    fields = _product_fields(event)
    stored_tlp = fields.get("tlp") if isinstance(fields.get("tlp"), str) else ""
    product_type = _product_type(tags)
    return {
        "kind": "product",
        "uuid": event.uuid,
        "type": product_type,
        "title": record_title(event.info),
        "date": str(event.date or ""),
        "tlp": access.product_tlp(tags, stored_tlp).upper(),
        "state": _product_state(fields, tags),
        "published_in_misp": bool(getattr(event, "published", False)),
        "misp_url": f"{config.MISP_WEBAPP_URL.rstrip('/')}/events/view/{event.uuid}",
        "zsazsa_path": _product_path(product_type, event.uuid),
    }


def _referenced_uuids(event) -> dict:
    """{uuid: role} of the events a product names: its source events, a
    briefing's stories, and the events a briefing lists under Also seen."""
    found = {}
    obj = _product_object(event)
    for attr in getattr(obj, "attributes", []) or []:
        role = "also seen" if attr.object_relation == "also-seen" else "source"
        for uuid in _UUID_RE.findall(str(attr.value)):
            found.setdefault(uuid.lower(), role)
    for report in misp_store.live_reports(event):
        if (report.name or "").startswith(_STORY_REPORT_PREFIX):
            for uuid in _UUID_RE.findall(report.content or ""):
                found.setdefault(uuid.lower(), "source")
    found.pop(event.uuid.lower(), None)
    return found


def _products_by_story(products: list) -> dict:
    """{story uuid: [(product summary, role)]} over these product events."""
    by_story = {}
    for event in products:
        summary = None
        for uuid, role in _referenced_uuids(event).items():
            summary = summary or _product_summary(event)
            by_story.setdefault(uuid, []).append((summary, role))
    return by_story


def _product_text(event, fields: dict) -> str:
    parts = [event.info or ""]
    for value in fields.values():
        parts.extend(value if isinstance(value, list) else [value])
    parts.extend(r.content or "" for r in _product_reports(event))
    return "\n".join(parts)


def search_products(query: str = "", product_types=None, threat_actor: str = "", malware: str = "", cve: str = "",
                    date_from: str = "", date_to: str = "", state: str = "", limit: int = DEFAULT_LIMIT) -> dict:
    date_from, date_to = _period(date_from, date_to)
    cve, limit = _cve(cve), _limit(limit)
    types = {product_type_label(t).lower() for t in _as_list(product_types)}
    cov = _coverage(date_from, date_to)
    entities = [resolve_entity(name) for name in (threat_actor, malware) if (name or "").strip()]
    terms = _terms(query)
    try:
        events = _product_events(_date_kwargs(date_from, date_to), cov)
    except Exception as exc:
        logger.warning("MCP: product search failed: %s", exc)
        cov["sources_failed"].append({"source": "webapp MISP (products)", "error": str(exc)})
        return {"total": 0, "products": [], "coverage": _done(cov)}
    cov["sources_searched"].append("webapp MISP (products)")

    matched = []
    for event in events:
        tags = _tag_names(event)
        fields = _product_fields(event)
        summary = _product_summary(event)
        if types and summary["type"].lower() not in types:
            continue
        if state and summary["state"].lower() != state.strip().lower():
            continue
        text = _product_text(event, fields)
        lowered, title = text.lower(), (event.info or "").lower()
        reasons, excerpt = [], ""
        if terms:
            if not all(t in lowered for t in terms):
                continue
            reasons.append("query in title" if all(t in title for t in terms) else "query in text")
            excerpt = _excerpt(text, max(terms, key=len))
        if not _entities_match(entities, tags, lowered, reasons):
            continue
        if cve:
            if not _names_in(lowered, [cve]):
                continue
            reasons.append(f"{cve} in text")
        if not access.allowed(summary["tlp"]):
            _withhold(cov, event.uuid)
            continue
        matched.append({**summary, "matched_on": reasons or ["in period"], "excerpt": excerpt})
    return _limited("products", matched, limit, cov)


def _entities_match(entities: list, tags, text_lower: str, reasons: list) -> bool:
    """Whether every entity is on the record, as a galaxy tag or by name; the
    reasons get how."""
    for entity in entities:
        if set(entity["tags"]) & set(tags):
            reasons.append(f"{entity['name']}: galaxy tag")
            continue
        name = _names_in(text_lower, entity["names"])
        if not name:
            return False
        reasons.append(f"{entity['name']}: in text" + ("" if name.lower() == entity["name"].lower() else f", as {name}"))
    return True


def _limited(key: str, records: list, limit: int, cov: dict) -> dict:
    records.sort(key=lambda r: r.get("date") or "", reverse=True)
    if len(records) > limit:
        cov["truncated"] = True
        _note(cov, f"{len(records)} matched; the newest {limit} are listed. Narrow the search or raise limit.")
    return {"total": len(records), key: records[:limit], "coverage": _done(cov)}


# ── Stories ──────────────────────────────────────────────────────────────────

def _story_status(tags, decision: dict | None, products: list, cov: dict, full: bool = False) -> dict:
    """What zsazsa recorded about a story, as it recorded it."""
    product_tags = sorted({t[len(_PRODUCT_SOURCE_PREFIX):-1] for t in tags if t.startswith(_PRODUCT_SOURCE_PREFIX)})
    listed = []
    for summary, role in products:
        if access.allowed(summary["tlp"]):
            listed.append({"uuid": summary["uuid"], "type": summary["type"], "title": summary["title"],
                           "state": summary["state"], "role": role})
        else:
            _withhold(cov, summary["uuid"])
    status = {
        "workflow_state": next((t.split("=", 1)[1].strip('"') for t in tags if t.startswith(_WORKFLOW_PREFIX)), ""),
        "rejected": collection_cache.WORKFLOW_REJECTED_TAG in tags,
        "dismissed": collection_cache.dismissed_tag() in tags,
        "follow_up": collection_cache.followup_tag() in tags,
        "product_tags": product_tags,
        "products": listed,
    }
    if decision:
        closed_at = decision.get("closed_at")
        analyser = {
            "outcomes": {product: entry.get("outcome", "") if isinstance(entry, dict) else entry
                         for product, entry in (decision.get("outcomes") or {}).items()},
            "closed_on_other_server": bool(closed_at),
            "closed_at": _dt.datetime.fromtimestamp(closed_at, _dt.timezone.utc).isoformat() if closed_at else "",
            "reason": decision.get("reason") or "",
            "has_relevance_verdict": decision.get("verdict") is not None,
        }
        if full:
            analyser["relevance_verdict"] = decision.get("verdict")
        status["analyser"] = analyser
    status["summary"] = _status_summary(status)
    return status


def _status_summary(status: dict) -> str:
    if status["rejected"] or (status.get("analyser") or {}).get("closed_on_other_server"):
        return "rejected"
    if status["dismissed"]:
        return "dismissed"
    if status["products"] or status["product_tags"]:
        return "used in a product"
    return "open"


def _story_summary(event, src: dict, decision, products: list, cov: dict, full: bool = False) -> dict:
    tags = _tag_names(event)
    return {
        "kind": "story",
        "uuid": event.uuid,
        "source": src["id"],
        "source_label": src.get("label") or src["id"],
        "title": event.info or "",
        "date": str(event.date or ""),
        "tlp": access.story_tlp(tags).upper(),
        "status": _story_status(tags, decision, products, cov, full),
        "misp_url": f"{_source_url(src)}/events/view/{event.uuid}",
        "zsazsa_path": _story_path(event.uuid, src["id"]),
    }


def _decisions(source_id: str, uuids) -> dict:
    """What the analyser recorded about these events, or {} when the database
    cannot be read: the stories are still worth listing without it."""
    try:
        return event_state.recorded(source_id, uuids)
    except Exception as exc:
        logger.warning("MCP: could not read the analyser's decisions for %s: %s", source_id, exc)
        return {}


def _matching_stories(client, group: list, filters: list, dates: dict, cov: dict) -> dict:
    """{uuid: (event, reasons, excerpt)} of a group's events that pass every filter."""
    per_filter = []
    for label, kind, value in filters:
        if kind == "query":
            hits = {uuid: hit[:3] for uuid, hit in _text_matches(client, group, value, dates, cov).items()}
        elif kind == "entity":
            hits = _entity_matches(client, group, value, dates, cov)
        else:
            hits = _cve_matches(client, group, value, dates, cov)
        per_filter.append((label, hits))
    if not per_filter:
        return {e.uuid: (e, ["in period"], "") for e in _period_events(client, group, dates, cov)}
    found = {}
    for uuid in set.intersection(*(set(hits) for _label, hits in per_filter)):
        event = per_filter[0][1][uuid][0]
        reasons = [f"{label}: {hits[uuid][1]}" for label, hits in per_filter]
        excerpt = next((hits[uuid][2] for _label, hits in per_filter if hits[uuid][2]), "")
        found[uuid] = (event, reasons, excerpt)
    return found


def search_stories(query: str = "", threat_actor: str = "", malware: str = "", cve: str = "", date_from: str = "",
                   date_to: str = "", sources=None, include_rejected: bool = True, limit: int = DEFAULT_LIMIT) -> dict:
    date_from, date_to = _period(date_from, date_to)
    cve, limit = _cve(cve), _limit(limit)
    filters = []
    if _terms(query):
        filters.append(("query", "query", query))
    for label, name in (("threat_actor", threat_actor), ("malware", malware)):
        if (name or "").strip():
            filters.append((label, "entity", resolve_entity(name)))
    if cve:
        filters.append(("cve", "cve", cve))
    if not filters and not date_from and not date_to:
        date_from = (_dt.date.today() - _dt.timedelta(days=_DEFAULT_PERIOD_DAYS)).isoformat()
    cov = _coverage(date_from, date_to)
    chosen = _story_sources(sources, cov)
    if not filters:
        _note(cov, "No query or filter was given, so these are the stories of the period.")
    dates = _date_kwargs(date_from, date_to)

    found = []
    for group in _source_groups(chosen):
        try:
            client = _source_client(group[0])
            matches = _matching_stories(client, group, filters, dates, cov)
        except Exception as exc:
            _source_failed(cov, group, exc)
            continue
        cov["sources_searched"].extend(src["id"] for src in group)
        found.extend(_with_decisions(group, matches))
    return _story_answer(found, include_rejected, limit, cov)


def _source_failed(cov: dict, group: list, exc: Exception) -> None:
    logger.warning("MCP: searching %s failed: %s", _group_label(group), exc)
    cov["sources_failed"].extend({"source": src["id"], "error": str(exc)} for src in group)


def _with_decisions(group: list, matches: dict) -> list:
    """(source, event, reasons, excerpt, decision) of each match, with what the
    analyser recorded about it."""
    by_source = {}
    for uuid, (event, reasons, excerpt) in matches.items():
        by_source.setdefault(_owner(event, group)["id"], []).append((event, reasons, excerpt))
    found = []
    for src in group:
        rows = by_source.get(src["id"], [])
        decisions = _decisions(src["id"], [event.uuid for event, _r, _e in rows]) if rows else {}
        found.extend((src, event, reasons, excerpt, decisions.get(event.uuid)) for event, reasons, excerpt in rows)
    return found


def _story_answer(found: list, include_rejected: bool, limit: int, cov: dict) -> dict:
    by_story = {}
    if found:
        try:
            by_story = _products_by_story(_product_events({}, cov))
        except Exception as exc:
            logger.warning("MCP: could not read the products to link stories to: %s", exc)
            _note(cov, f"The products could not be read, so stories are not linked to them: {exc}")
    stories = []
    for src, event, reasons, excerpt, decision in found:
        if not access.allowed(access.story_tlp(_tag_names(event))):
            _withhold(cov, f"{src['id']}:{event.uuid}")
            continue
        story = _story_summary(event, src, decision, by_story.get(event.uuid.lower(), []), cov)
        if not include_rejected and story["status"]["summary"] in ("rejected", "dismissed"):
            continue
        stories.append({**story, "matched_on": reasons, "excerpt": excerpt})
    return _limited("stories", stories, limit, cov)


# ── One record ───────────────────────────────────────────────────────────────

def get_record(uuid: str, source: str = "") -> dict:
    """One product with its full text, or one story with its article, AI
    summary and the decisions recorded about it."""
    uuid = _uuid(uuid)
    cov = _coverage()
    try:
        product = _product_event(uuid)
    except Exception as exc:
        logger.warning("MCP: could not look for product %s: %s", uuid, exc)
        cov["sources_failed"].append({"source": "webapp MISP (products)", "error": str(exc)})
        product = None
    else:
        cov["sources_searched"].append("webapp MISP (products)")
    if product is not None:
        return _gated(_product_record(product), cov)

    groups = _source_groups(_story_sources((), cov))
    groups.sort(key=lambda group: source not in {src["id"] for src in group})
    for group in groups:
        try:
            client = _source_client(group[0])
            events = _search(client, cov, _group_label(group), uuid=uuid, metadata=False)
        except Exception as exc:
            _source_failed(cov, group, exc)
            continue
        cov["sources_searched"].extend(src["id"] for src in group)
        for event in events:
            src = _owner(event, group)
            if src is not None:
                return _gated(_story_record(event, src, cov), cov)
    _note(cov, "No product or collected story with this UUID was found.")
    return {"record": None, "coverage": _done(cov)}


def _gated(record: dict, cov: dict) -> dict:
    if not access.allowed(record["tlp"]):
        _withhold(cov, record["uuid"])
        return {"record": None, "coverage": _done(cov)}
    return {"record": record, "coverage": _done(cov)}


def _product_event(uuid: str):
    misp = misp_store._misp()
    result = misp.search(controller="events", uuid=uuid, tags=[f'{PRODUCT_TAG_PREFIX}"%"'], metadata=False,
                         pythonify=True)
    if isinstance(result, dict):
        raise RuntimeError(collection_cache._search_payload_error(result) or "MISP refused the search")
    return next((e for e in result or [] if e.uuid.lower() == uuid), None)


def _product_record(event) -> dict:
    record = _product_summary(event)
    record["fields"] = _product_fields(event)
    record["reports"] = [{"name": r.name, **_capped(r.content)} for r in _product_reports(event)]
    record["references"] = [{"uuid": uuid, "role": role} for uuid, role in _referenced_uuids(event).items()]
    return record


def _story_record(event, src: dict, cov: dict) -> dict:
    try:
        by_story = _products_by_story(_product_events({}, cov))
    except Exception as exc:
        logger.warning("MCP: could not read the products to link a story to: %s", exc)
        _note(cov, f"The products could not be read, so the story is not linked to them: {exc}")
        by_story = {}
    decision = _decisions(src["id"], [event.uuid]).get(event.uuid)
    record = _story_summary(event, src, decision, by_story.get(event.uuid.lower(), []), cov, full=True)
    try:
        history = db.event_history(event.uuid)
    except Exception as exc:
        logger.warning("MCP: could not read the event log for %s: %s", event.uuid, exc)
        history = []
    tags = _tag_names(event)
    reports = misp_store.live_reports(event)
    article = collection_cache.article_report(reports)
    rejection = next((r for r in reports if (r.name or "").startswith(collection_cache.REJECTION_PREFIX)), None)
    record.update({
        "article_url": misp_store.extract_source_url(event),
        "scope": misp_store.context_from_tags(tags),
        "tags": tags,
        "imported_from_report": misp_store.report_of(tags),
        "article": _capped(article.content) if article else None,
        "ai_summary": collection_cache.ai_summary(reports),
        "analyser_rejection_note": (rejection.content or "") if rejection else "",
        "history": history,
    })
    return record


# ── A period ─────────────────────────────────────────────────────────────────

def period_overview(date_from: str = "", date_to: str = "", sources=None) -> dict:
    """What was collected and produced in a period: counts by source, status
    and scope, the products, and the stories with their summaries."""
    date_from, date_to = _period(date_from, date_to)
    date_to = date_to or _dt.date.today().isoformat()
    date_from = date_from or (_dt.date.fromisoformat(date_to) - _dt.timedelta(days=_DEFAULT_PERIOD_DAYS)).isoformat()
    if date_from > date_to:
        raise ValueError("date_from is after date_to")
    cov = _coverage(date_from, date_to)
    chosen = _story_sources(sources, cov)
    dates = _date_kwargs(date_from, date_to)

    try:
        products = _product_events(dates, cov)
        cov["sources_searched"].append("webapp MISP (products)")
    except Exception as exc:
        logger.warning("MCP: product search failed: %s", exc)
        cov["sources_failed"].append({"source": "webapp MISP (products)", "error": str(exc)})
        products = []
    by_story = _products_by_story(products)

    stories, clients = [], {}
    for group in _source_groups(chosen):
        try:
            client = _source_client(group[0])
            events = _period_events(client, group, dates, cov)
        except Exception as exc:
            _source_failed(cov, group, exc)
            continue
        cov["sources_searched"].extend(src["id"] for src in group)
        clients.update((src["id"], client) for src in group)
        for src, event, _reasons, _excerpt, decision in _with_decisions(group, {e.uuid: (e, [], "") for e in events}):
            if not access.allowed(access.story_tlp(_tag_names(event))):
                _withhold(cov, f"{src['id']}:{event.uuid}")
                continue
            story = _story_summary(event, src, decision, by_story.get(event.uuid.lower(), []), cov)
            stories.append((story, misp_store.context_from_tags(_tag_names(event))))

    product_rows = []
    for event in products:
        summary = _product_summary(event)
        if access.allowed(summary["tlp"]):
            product_rows.append(summary)
        else:
            _withhold(cov, event.uuid)

    stories.sort(key=lambda pair: pair[0]["date"], reverse=True)
    listed = [story for story, _scope in stories[:_PERIOD_STORIES]]
    if len(stories) > _PERIOD_STORIES:
        cov["truncated"] = True
        _note(cov, f"{len(stories)} stories in the period; the newest {_PERIOD_STORIES} are listed, "
                   "the counts cover them all.")
    _add_summaries(listed[:_PERIOD_SUMMARIES], chosen, clients, cov)
    return {
        "period": {"from": date_from, "to": date_to},
        "counts": _period_counts(stories, product_rows),
        "stories": listed,
        "products": sorted(product_rows, key=lambda p: p["date"], reverse=True),
        "coverage": _done(cov),
    }


def _top(values) -> list:
    counts = {}
    for value in values:
        counts[value] = counts.get(value, 0) + 1
    return [{"value": v, "count": n} for v, n in sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))]


def _period_counts(stories: list, products: list) -> dict:
    scope = {key: [v for _story, s in stories for v in s[key]]
             for key in ("threat_actors", "sectors", "techniques", "geographic_scope")}
    return {
        "stories": len(stories),
        "stories_by_source": _top(story["source_label"] for story, _scope in stories),
        "stories_by_status": _top(story["status"]["summary"] for story, _scope in stories),
        "stories_by_threat_actor": _top(scope["threat_actors"])[:_TOP_SCOPE_VALUES],
        "stories_by_sector": _top(scope["sectors"])[:_TOP_SCOPE_VALUES],
        "stories_by_technique": _top(scope["techniques"])[:_TOP_SCOPE_VALUES],
        "stories_by_geography": _top(scope["geographic_scope"])[:_TOP_SCOPE_VALUES],
        "products": len(products),
        "products_by_type": _top(p["type"] or "unknown" for p in products),
        "products_by_state": _top(p["state"] or "unknown" for p in products),
    }


def _add_summaries(stories: list, sources: list, clients: dict, cov: dict) -> None:
    """Give each story its AI summary, or the start of its article when it has
    none, read in one search per source."""
    by_source = {}
    for story in stories:
        by_source.setdefault(story["source"], []).append(story)
    for src in sources:
        wanted = by_source.get(src["id"])
        client = clients.get(src["id"])
        if not wanted or client is None:
            continue
        try:
            events = _search(client, cov, src["id"], uuid=[s["uuid"] for s in wanted], metadata=False)
        except Exception as exc:
            logger.warning("MCP: could not read the summaries on %s: %s", src["id"], exc)
            _note(cov, f"The summaries of {src['id']} could not be read: {exc}")
            continue
        texts = {}
        for event in events:
            reports = misp_store.live_reports(event)
            article = collection_cache.article_report(reports)
            texts[event.uuid] = collection_cache.ai_summary(reports) or (
                _excerpt(article.content, "") if article else "")
        for story in wanted:
            story["summary"] = texts.get(story["uuid"], "")
