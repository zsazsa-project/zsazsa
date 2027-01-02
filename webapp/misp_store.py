"""
MISP storage backend for the zsazsa CTI program.

One MISP event per stakeholder, PIR, and GIR. Fields are stored inside a
custom MISP object (zsazsa-stakeholder, zsazsa-pir, zsazsa-gir) whose
definition templates live in webapp/misp_objects/objects/. Focus points are
kept as event-level text attributes with comment 'zsazsa:fp' so they can be
added and deleted independently without rebuilding the whole object.

PIR/GIR ownership is recorded by storing the stakeholder event UUID in the
owner-uuid object attribute, with name and role denormalised so list views
never need a second API call per row.

List-valued scope fields (geographic-scope, sectors, threat-types,
threat-actors, out-of-scope) are stored as JSON arrays inside a single text
attribute.
"""

import csv
import hashlib
import io
import json
import logging
import os
import secrets
import sqlite3
import threading
import time
import urllib3
import re
from collections import Counter
from datetime import date, datetime, timedelta, timezone
from functools import cache, partial
from types import SimpleNamespace
from uuid import UUID, uuid5

import config
import requests
from analyser import event_state, tagger
from analyser.settings import LEVELS
from core.db import next_sequence_value
from core.vuln_lookup import CVE_RE
from pymisp import MISPAttribute, MISPEvent, MISPObject, PyMISP
from webapp import misp_session
from webapp.collection_cache import (AI_SUMMARY_PREFIX, LOOKUP_REPORT_PREFIX, event_tlp, manual_source_id,
                                     set_misp_version, source_slug)
from webapp.models import REQUIREMENT_DEFAULTS, STAKEHOLDER_ROLES, TLP_LEVELS
from webapp.utils import (PRODUCT_TAG_PREFIX, human_size, markdown_list, nest_headings, ordered_counts,
                          scraper_enabled, tlp_of)

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
logger = logging.getLogger(__name__)

_UUID_RE = re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b")


def _extract_uuid(value: str) -> str:
    m = _UUID_RE.search((value or "").strip())
    return m.group(0).lower() if m else ""

_FP_COMMENT = "zsazsa:fp"

# PyMISP resolves templates as {_OBJECTS_PATH}/{name}/definition.json
_OBJECTS_PATH = os.path.join(os.path.dirname(__file__), "misp_objects", "objects")

# Galaxy UUIDs for scope fields
GALAXY_COUNTRY = "84668357-5a8c-4bdd-9f0f-6b50b2aee4c1"
GALAXY_TARGET_INFORMATION = "709ed29c-aa00-11e9-82cd-67ac1a6ee3bc"
GALAXY_SECTOR = "e1bb134c-ae4d-11e7-8aa9-f78a37325439"
GALAXY_THREAT_ACTOR = "698774c7-8022-42c4-917f-8d6e4f06ada3"
GALAXY_MITRE_ATTACK = "c4e851fa-775f-11e7-8163-b774922098cd"

# Fallback tag prefixes used when the cluster object has no tag_name attribute
_GALAXY_TAG_PREFIX = {
    GALAXY_COUNTRY: 'misp-galaxy:country',
    GALAXY_TARGET_INFORMATION: 'misp-galaxy:target-information',
    GALAXY_SECTOR: 'misp-galaxy:sector',
    GALAXY_THREAT_ACTOR: 'misp-galaxy:threat-actor',
    GALAXY_MITRE_ATTACK: 'misp-galaxy:mitre-attack-pattern',
}

# Used to identify and remove stale scope tags on event update
_SCOPE_TAG_PREFIXES = (
    'misp-galaxy:country=',
    'misp-galaxy:target-information=',
    'misp-galaxy:sector=',
    'misp-galaxy:threat-actor=',
)

_galaxy_cache: dict = {}  # galaxy_uuid -> (timestamp, values_list, tag_map)
_cluster_uuids: dict = {}  # tag of a cluster -> its uuid, of the galaxies fetched
_GALAXY_TTL = 600  # seconds


# ── Connection ────────────────────────────────────────────────────────────────

# Per-request timeout (seconds) for MISP calls, so an unreachable or slow server
# cannot hang a page indefinitely. HEALTH_CHECK_TIMEOUT is shorter, used for the
# connection probes on the pipeline page where several servers are checked.
HTTP_TIMEOUT = 30
HEALTH_CHECK_TIMEOUT = 8
_SEARCH_PAGE_SIZE = 500
# restSearch sets no order unless asked, and the database then answers oldest
# first, so a search cut off by its limit drops the newest events. PyMISP passes
# `order` on as it is; a MISP that does not accept it drops it from the request
# and answers as before.
NEWEST_FIRST = "id desc"
# A server that ignores `page` would hand back a full page forever; stop there.
_SEARCH_MAX_PAGES = 200


def _search_all(misp, strict=False, **kwargs):
    """Return every page of a MISP event search, or the error response as-is.

    Callers check `isinstance(events, dict)` for a failed search, so an error on
    the first page is returned unchanged. An error part-way through is logged
    and the pages fetched so far are returned. With ``strict``, for a caller
    that decides from the result, as the analyser does, a search that failed
    or stopped short raises instead.
    """
    kwargs = dict(kwargs)
    limit = int(kwargs.pop("limit", _SEARCH_PAGE_SIZE))
    events = []
    for page in range(1, _SEARCH_MAX_PAGES + 1):
        result = misp.search(limit=limit, page=page, **kwargs)
        if isinstance(result, dict):
            if strict:
                raise RuntimeError(f"MISP search page {page} failed: {result.get('errors') or result}")
            if not events:
                return result
            logger.warning("MISP search page %s failed after %s results: %s",
                           page, len(events), result.get("errors") or result)
            return events
        if not result:
            return events
        events.extend(result)
        if len(result) < limit:
            return events
    if strict:
        raise RuntimeError(f"MISP search stopped at {_SEARCH_MAX_PAGES} pages")
    logger.warning("MISP search stopped at %s pages (%s results)", _SEARCH_MAX_PAGES, len(events))
    return events


def _tagged_events(tag, strict=False):
    """Every event with one of zsazsa's record tags, [] when MISP could not say.
    With ``strict``, as the analyser reads, a failed read raises instead."""
    events = _search_all(_misp(), strict=strict, tags=[tag], pythonify=True)
    return [] if not events or isinstance(events, dict) else events


def _misp():
    # Cache per Flask request via g; fall back to a fresh connection outside Flask (analyser).
    try:
        from flask import g
        if not hasattr(g, '_webapp_misp'):
            g._webapp_misp = PyMISP(
                config.MISP_WEBAPP_URL,
                config.MISP_WEBAPP_KEY,
                config.MISP_WEBAPP_VERIFYCERT,
                timeout=HTTP_TIMEOUT,
            )
        return g._webapp_misp
    except RuntimeError:
        return PyMISP(
            config.MISP_WEBAPP_URL,
            config.MISP_WEBAPP_KEY,
            config.MISP_WEBAPP_VERIFYCERT,
            timeout=HTTP_TIMEOUT,
        )


def _scraper_misp():
    try:
        from flask import g
        if not hasattr(g, '_scraper_misp'):
            g._scraper_misp = PyMISP(
                config.MISP_URL,
                config.MISP_KEY,
                config.MISP_VERIFYCERT,
                timeout=HTTP_TIMEOUT,
            )
        return g._scraper_misp
    except RuntimeError:
        return PyMISP(
            config.MISP_URL,
            config.MISP_KEY,
            config.MISP_VERIFYCERT,
            timeout=HTTP_TIMEOUT,
        )


def misp_address(url: str) -> str:
    """The address of a MISP server, written one way, to tell servers apart."""
    return (url or "").strip().rstrip("/").lower()


def note_misp_version(address: str, misp) -> str:
    """Keep the version a MISP server gave when it was connected to, and return it."""
    version = str(misp.misp_instance_version.get("version") or "")
    if version:
        set_misp_version(address, version)
    return version


# ── Galaxy cluster fetching ───────────────────────────────────────────────────

def _fetch_galaxy_clusters(galaxy_uuid: str) -> list:
    """Return a sorted list of cluster value strings for the given galaxy UUID.

    Results are cached for _GALAXY_TTL seconds to avoid hammering MISP on
    every form load. The cache also stores a value->tag_name mapping used
    when writing galaxy scope fields as MISP tags.
    """
    now = time.time()
    if galaxy_uuid in _galaxy_cache:
        ts, values, _ = _galaxy_cache[galaxy_uuid]
        if now - ts < _GALAXY_TTL:
            return values
    try:
        m = _misp()
        clusters = m.search_galaxy_clusters(galaxy_uuid, pythonify=True)
        if isinstance(clusters, dict):
            # Not kept: a save in the next ten minutes would read the galaxy
            # as empty.
            logger.warning("Failed to fetch galaxy %s: %s", galaxy_uuid, clusters.get("errors") or clusters)
            return []
        if not clusters:
            values = []
            tag_map = {}
        else:
            prefix = _GALAXY_TAG_PREFIX.get(galaxy_uuid)
            value_set = set()
            tag_map = {}
            for c in clusters:
                if not hasattr(c, "value"):
                    continue
                value_set.add(c.value)
                tag_name = getattr(c, "tag_name", None)
                if not tag_name and prefix:
                    tag_name = f'{prefix}="{c.value}"'
                if tag_name:
                    tag_map[c.value] = tag_name
                    _cluster_uuids[tag_name] = getattr(c, "uuid", "") or ""
            values = sorted(value_set)
        _galaxy_cache[galaxy_uuid] = (now, values, tag_map)
        return values
    except Exception as exc:
        logger.warning("Failed to fetch galaxy %s: %s", galaxy_uuid, exc)
        return []


def _galaxy_tag_map(galaxy_uuid: str) -> dict:
    """Return the value->tag_name mapping for a galaxy, fetching if needed."""
    entry = _galaxy_cache.get(galaxy_uuid)
    if entry:
        ts, _, tag_map = entry
        if time.time() - ts < _GALAXY_TTL:
            return tag_map
    _fetch_galaxy_clusters(galaxy_uuid)
    entry = _galaxy_cache.get(galaxy_uuid)
    return entry[2] if entry else {}


def _build_scope_tags(data: dict) -> list:
    """Return MISP galaxy tag strings for geographic_scope, sectors, threat_actors.

    Lookup is case-insensitive so stored values normalised to a different case
    still resolve to the correct tag, and ignores surrounding spaces, which a
    galaxy value can have ("bonaire, saint eustatius and saba ").
    """
    tags = []
    geo_maps_ci = [
        {k.strip().lower(): v for k, v in _galaxy_tag_map(GALAXY_COUNTRY).items()},
        {k.strip().lower(): v for k, v in _galaxy_tag_map(GALAXY_TARGET_INFORMATION).items()},
    ]
    for v in data.get("geographic_scope") or []:
        for gm_ci in geo_maps_ci:
            tag = gm_ci.get(v.strip().lower())
            if tag:
                tags.append(tag)
                break
    sector_map_ci = {k.strip().lower(): v for k, v in _galaxy_tag_map(GALAXY_SECTOR).items()}
    for v in data.get("sectors") or []:
        tag = sector_map_ci.get(v.strip().lower())
        if tag:
            tags.append(tag)
    ta_map_ci = {k.lower(): v for k, v in _galaxy_tag_map(GALAXY_THREAT_ACTOR).items()}
    for v in data.get("threat_actors") or []:
        tag = ta_map_ci.get(v.lower())
        if tag:
            tags.append(tag)
    return tags


def _ensure_tag(misp, tag_name: str):
    """Create a MISP tag if it does not already exist."""
    from pymisp import MISPTag
    t = MISPTag()
    t.from_dict(name=tag_name)
    r = misp.add_tag(t)
    if isinstance(r, dict) and "errors" in r:
        logger.debug("add_tag %s: %s (may already exist)", tag_name, r["errors"])


def _apply_scope_tags(misp, event_uuid: str, data: dict, new_info: str = None, _event=None, local=False):
    """Apply scope galaxy tags using individual tag/untag API calls.

    Calls misp.tag()/misp.untag() per tag which is the only reliable path
    for galaxy tags. Falls back to creating missing tags via _ensure_tag.
    Pass _event to avoid a redundant fetch when the caller already has it.
    Pass local=True to attach the galaxy tags as local (not federated).
    """
    event = _event or misp.get_event(event_uuid, pythonify=True)
    if isinstance(event, dict) or event is None:
        logger.warning("_apply_scope_tags: could not fetch event %s", event_uuid)
        return
    if new_info:
        _check(misp.update_event({"Event": {"id": event.id, "info": new_info}}), "rename the record")
    current_scope = {t.name for t in (getattr(event, "tags", []) or [])
                     if t.name.startswith(_SCOPE_TAG_PREFIXES)}
    wanted = set(_build_scope_tags(data))
    # A tag goes when its value has gone from the record, not when the galaxy
    # lookup misses it: with MISP unable to list a galaxy, wanted is empty.
    values = {v.strip().lower() for key in ("geographic_scope", "sectors", "threat_actors")
              for v in data.get(key) or []}
    gone = {name for name in current_scope - wanted if name.split("=", 1)[1].strip('"').strip().lower() not in values}
    _change_tags(misp, event_uuid, gone, wanted - current_scope, local=local)


def _change_tags(misp, event_uuid: str, remove, add, local=False):
    """Take tags off an event and put others on, creating the ones MISP does
    not have. One it refuses is logged."""
    for name in sorted(remove):
        r = misp.untag(event_uuid, name)
        if isinstance(r, dict) and "errors" in r:
            logger.warning("untag %s from %s: %s", name, event_uuid, r["errors"])
    for name in sorted(add):
        r = misp.tag(event_uuid, name, local=local)
        if isinstance(r, dict) and "errors" in r:
            logger.warning("tag %s on %s failed, trying to create: %s", name, event_uuid, r["errors"])
            _ensure_tag(misp, name)
            r2 = misp.tag(event_uuid, name, local=local)
            if isinstance(r2, dict) and "errors" in r2:
                logger.error("tag %s still failed after create: %s", name, r2["errors"])


_STORY_TECHNIQUE_RE = re.compile(r'\bT\d{4}(?:\.\d{3})?\b')
_CTI_EVAL_TAG_RE = re.compile(r'^cti-evaluation:([a-z-]+)="([a-z-]+)"$')


def extract_story_context(event) -> dict:
    """Pull reusable scope, source-rating, and CTI-evaluation tags off a source event.

    Used when a story is added to a daily briefing so the original event's
    classification (geographic/sector/threat-actor/technique scope, Admiralty
    Scale ratings, CTI-evaluation taxonomy tags) survives onto the story
    instead of being lost when the article is folded into the briefing.
    """
    return context_from_tags([getattr(t, "name", "") or "" for t in getattr(event, "tags", []) or []])


def context_from_tags(tag_names) -> dict:
    """extract_story_context() for a list of tag names, such as a cached event's."""
    geographic_scope, sectors, threat_actors, techniques = [], [], [], []
    source_reliability, information_credibility = "", ""
    cti_evaluation = {}
    for name in tag_names:
        if name.startswith('misp-galaxy:country=') or name.startswith('misp-galaxy:target-information='):
            v = name.split('=', 1)[1].strip('"')
            if v and v not in geographic_scope:
                geographic_scope.append(v)
        elif name.startswith('misp-galaxy:sector='):
            v = name.split('=', 1)[1].strip('"')
            if v and v not in sectors:
                sectors.append(v)
        elif name.startswith('misp-galaxy:threat-actor='):
            v = name.split('=', 1)[1].strip('"')
            if v and v not in threat_actors:
                threat_actors.append(v)
        elif name.startswith('misp-galaxy:mitre-attack-pattern='):
            m = _STORY_TECHNIQUE_RE.search(name)
            if m and m.group(0) not in techniques:
                techniques.append(m.group(0))
        elif name.startswith('admiralty-scale:source-reliability='):
            source_reliability = name.split('=', 1)[1].strip('"').upper()
        elif name.startswith('admiralty-scale:information-credibility='):
            information_credibility = name.split('=', 1)[1].strip('"')
        else:
            m = _CTI_EVAL_TAG_RE.match(name)
            if m:
                cti_evaluation[m.group(1)] = m.group(2)
    return {
        "geographic_scope": geographic_scope,
        "sectors": sectors,
        "threat_actors": threat_actors,
        "techniques": techniques,
        "source_reliability": source_reliability,
        "information_credibility": information_credibility,
        "cti_evaluation": cti_evaluation,
    }


def cve_ids(values) -> list:
    return list(dict.fromkeys(v.upper() for v in values if CVE_RE.fullmatch(v or "")))


def collection_source_reliabilities() -> dict:
    """The Admiralty reliability set on each manual collection source, by its id in the collection cache."""
    try:
        return {manual_source_id(src.name): src.source_reliability for src in list_collection_sources() if src.name}
    except Exception as exc:
        logger.warning("Could not read the collection source ratings: %s", exc)
        return {}


def source_assessment(row, reliabilities) -> dict:
    """How a campaign or a threat landscape report first rates a source, from
    its row in the collection cache: its TLP and CVEs, the relevance of its
    cti-evaluation tag, and its Admiralty rating, with the reliability set on
    its collection source when the event has none of its own."""
    context = context_from_tags(row["tags"])
    rated = context["cti_evaluation"].get("relevance", "")
    return {
        "tlp": event_tlp(row["tags"]),
        "cves": cve_ids(row.get("vulnerability_ids") or []),
        "relevance": rated if rated in LEVELS else "",
        "source_reliability": context["source_reliability"] or reliabilities.get(row["source_id"], ""),
        "information_credibility": context["information_credibility"],
    }


def galaxy_countries() -> list:
    return _fetch_galaxy_clusters(GALAXY_COUNTRY)


def galaxy_target_information() -> list:
    return _fetch_galaxy_clusters(GALAXY_TARGET_INFORMATION)


def _dedupe_casing(values):
    """Deduplicate strings case-insensitively, keeping the best-cased form.

    The Country and Target Information galaxies sometimes have the same
    place under different casing (e.g. "Belgium" and "belgium"). Picking one
    canonical entry avoids showing both as separate, selectable options.
    A capitalised form (e.g. "Belgium") is preferred over an all-lowercase one.
    """
    best = {}
    order = []
    for v in values:
        v = (v or "").strip()
        if not v:
            continue
        key = v.lower()
        if key not in best:
            best[key] = v
            order.append(key)
        elif best[key].islower() and not v.islower():
            best[key] = v
    return [best[key] for key in order]


def galaxy_geography() -> list:
    """Geographic scope = Country galaxy ∪ Target Information galaxy.

    Some event creators tag geographic targets via the Country galaxy and
    others via the Target Information galaxy. We expose both as a single
    combined list so a PIR scope catches either tagging style.
    """
    return sorted(_dedupe_casing(galaxy_countries() + galaxy_target_information()))


def galaxy_sectors() -> list:
    return _fetch_galaxy_clusters(GALAXY_SECTOR)


def galaxy_threat_actors() -> list:
    return _fetch_galaxy_clusters(GALAXY_THREAT_ACTOR)


# Value -> cluster UUID map for the threat-actor galaxy, cached so enrichment
# does not re-list all clusters on every save.
_ta_uuid_cache: dict = {}
_ta_uuid_ts: float = 0.0


def _threat_actor_uuid(value: str):
    """Return the threat-actor galaxy cluster UUID for a value, or None."""
    global _ta_uuid_ts
    now = time.time()
    if not _ta_uuid_cache or now - _ta_uuid_ts >= _GALAXY_TTL:
        try:
            clusters = _misp().search_galaxy_clusters(GALAXY_THREAT_ACTOR, pythonify=True)
            if isinstance(clusters, list):
                _ta_uuid_cache.clear()
                for c in clusters:
                    if getattr(c, "value", None) and getattr(c, "uuid", None):
                        _ta_uuid_cache[c.value.lower()] = c.uuid
                _ta_uuid_ts = now
        except Exception as exc:
            logger.warning("Failed to list threat-actor clusters: %s", exc)
    return _ta_uuid_cache.get((value or "").lower())


def threat_actor_galaxy_meta(value: str) -> dict:
    """Return enrichment data for a threat-actor galaxy cluster.

    Cluster metadata is stored as GalaxyElement key/value rows (capabilities,
    mode-of-operation, synonyms, refs, victimology). Returns each as a list of
    strings; empty dict for a custom (non-galaxy) actor.
    """
    uuid = _threat_actor_uuid(value)
    if not uuid:
        return {}
    try:
        raw = _misp().get_galaxy_cluster(uuid, pythonify=False)
    except Exception as exc:
        logger.warning("get_galaxy_cluster %s failed: %s", uuid, exc)
        return {}
    gc = raw.get("GalaxyCluster", raw) if isinstance(raw, dict) else {}
    agg: dict = {}
    for el in gc.get("GalaxyElement") or []:
        key = el.get("key")
        if key:
            agg.setdefault(key, []).append(el.get("value"))
    return {
        "capabilities": agg.get("capabilities") or [],
        "mode_of_operation": agg.get("mode-of-operation") or [],
        "synonyms": agg.get("synonyms") or [],
        "refs": agg.get("refs") or [],
        "victimology": agg.get("victimology") or [],
        "suspected_origin": agg.get("country") or agg.get("nationality") or [],
        "motivation": agg.get("motive") or agg.get("cfr-type-of-incident") or [],
        "sponsorship": agg.get("cfr-suspected-state-sponsor") or [],
        # Who the actor is recorded as having gone after, which is the scope of
        # a profile: countries and organisations in one, sectors in the other.
        "victims": agg.get("cfr-suspected-victims") or [],
        "target_categories": agg.get("cfr-target-category") or [],
    }


def _match_scope_items(values, items):
    """The scope items named by a set of galaxy values.

    A value naming no item is dropped, since the scope fields only take what
    their galaxy offers. CFR says "Government" where the sector galaxy says
    "Government, Administration", so naming the part before the comma counts.
    """
    exact = {i.lower(): i for i in items}
    head = {}
    for item in items:
        head.setdefault(item.split(",")[0].strip().lower(), item)
    found = []
    for value in values:
        name = (value or "").strip().lower()
        item = exact.get(name) or head.get(name)
        if item and item not in found:
            found.append(item)
    return found


_MITRE_CACHE_FILE = os.path.join(os.path.dirname(__file__), "..", "data", "mitre-attack-pattern.json")


def scope_galaxy_items() -> dict:
    """Return galaxy items paired with their MISP tag strings for each scope category.

    Used by the data-collection scope-tagging feature. Each category is a list of
    {"value": str, "tag": str} dicts. Items without a resolvable tag are omitted.
    """
    def _pairs(values, *maps, fallback_prefix=None):
        # Look up case-insensitively: galaxy_geography() may return a value in a
        # different casing than the source galaxy used (see _dedupe_casing).
        ci_maps = [{k.lower(): v for k, v in m.items()} for m in maps]
        out = []
        for v in values:
            tag = None
            for m in ci_maps:
                tag = m.get(v.lower())
                if tag:
                    break
            if not tag and fallback_prefix:
                tag = f'{fallback_prefix}="{v}"'
            if tag:
                out.append({"value": v, "tag": tag})
        return out

    geo_map_c = _galaxy_tag_map(GALAXY_COUNTRY)
    geo_map_t = _galaxy_tag_map(GALAXY_TARGET_INFORMATION)
    sec_map = _galaxy_tag_map(GALAXY_SECTOR)
    ta_map = _galaxy_tag_map(GALAXY_THREAT_ACTOR)
    # No tag-map lookup for MITRE: the local JSON file (used when available) does
    # not populate _galaxy_cache, so _galaxy_tag_map would trigger a live API call
    # only to be superseded by the fallback prefix anyway.  The tag format is fixed.

    return {
        "geo": _pairs(galaxy_geography(), geo_map_c, geo_map_t,
                      fallback_prefix="misp-galaxy:country"),
        "sectors": _pairs(galaxy_sectors(), sec_map,
                          fallback_prefix="misp-galaxy:sector"),
        "threat_actors": _pairs(galaxy_threat_actors(), ta_map,
                                fallback_prefix="misp-galaxy:threat-actor"),
        "mitre": _pairs(galaxy_mitre_attack_patterns(),
                        fallback_prefix="misp-galaxy:mitre-attack-pattern"),
    }


def galaxy_mitre_attack_patterns() -> list:
    """Return MITRE ATT&CK technique names.

    Primary source: data/mitre-attack-pattern.json (populate with scripts/fetch_mitre_galaxy.py).
    Falls back to the MISP galaxy cluster query when the local file is missing or empty.
    """
    try:
        path = os.path.normpath(_MITRE_CACHE_FILE)
        if os.path.isfile(path):
            with open(path, encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, list) and data:
                return data
    except Exception as exc:
        logger.warning("Could not load local MITRE cache: %s", exc)
    return _fetch_galaxy_clusters(GALAXY_MITRE_ATTACK)


# Technique id -> technique name, refreshed on the same cycle as the galaxies so
# a re-run of scripts/fetch_mitre_galaxy.py is picked up without a restart.
_mitre_name_cache: dict = {}
_mitre_name_ts: float = 0.0


def mitre_technique_label(value: str) -> str:
    """Return "T1566 - Phishing" for a bare ATT&CK technique id.

    Briefing stories store bare ids (that is all the galaxy tag has), which
    say little on their own; the galaxy list holds "<name> - <id>" strings, so
    the name can be resolved locally. Anything that is not a bare id is returned
    untouched: galaxy picks already have the name, and analyst-written detection
    notes must not be rewritten.
    """
    global _mitre_name_ts
    raw = (value or "").strip()
    if not _STORY_TECHNIQUE_RE.fullmatch(raw):
        return raw
    now = time.time()
    if not _mitre_name_cache or now - _mitre_name_ts >= _GALAXY_TTL:
        entries = galaxy_mitre_attack_patterns()
        if entries:
            _mitre_name_cache.clear()
            for entry in entries:
                found = _STORY_TECHNIQUE_RE.search(entry or "")
                if found:
                    _mitre_name_cache[found.group(0)] = entry[:found.start()].strip(" -")
            _mitre_name_ts = now
    name = _mitre_name_cache.get(raw)
    return f"{raw} - {name}" if name else raw


def technique_id(value: str) -> str:
    """The ATT&CK id in a technique reference, "T1566" from "Phishing - T1566", or ""."""
    found = _STORY_TECHNIQUE_RE.search(value or "")
    return found.group(0) if found else ""


def galaxy_values(values, items) -> list:
    """Stored values as a galaxy pick-list names them. A technique stored by its
    id alone, as a story's scope keeps it ("T1059"), is the galaxy's entry for
    that id ("Command and Scripting Interpreter - T1059"); anything else stays as
    stored."""
    known = {item.lower() for item in items}
    by_id = {technique_id(item): item for item in items if technique_id(item)}
    return [by_id.get(technique_id(v), v) if v.lower() not in known else v for v in values or []]


def technique_parts(value: str) -> tuple:
    """("T1566", "Phishing") for "Phishing - T1566", as the form stores a
    technique, for "T1566 - Phishing", and for a bare "T1566" the galaxy names.
    Text without an id comes back as ("", text)."""
    tid = technique_id(value)
    if not tid:
        return "", (value or "").strip()
    name = (value or "").replace(tid, "", 1).strip(" -") or mitre_technique_label(tid).replace(tid, "", 1).strip(" -")
    return tid, name


def mitre_technique_labels(values) -> list:
    """Map a list of technique references through mitre_technique_label()."""
    return [mitre_technique_label(v) for v in (values or []) if v]


# ── Connectivity tests ────────────────────────────────────────────────────────

def _test_connection(url, key, verify):
    try:
        m = PyMISP(url, key, verify, timeout=HEALTH_CHECK_TIMEOUT)
        resp = m.misp_instance_version
        if isinstance(resp, dict) and "version" in resp:
            return {"ok": True, "version": resp["version"], "url": url}
        return {"ok": False, "url": url, "error": "Unexpected response from server"}
    except Exception as exc:
        logger.warning("MISP connection test to %s failed (%s)", url, type(exc).__name__)
        return {"ok": False, "url": url, "error": _connection_failure(exc)}


def _connection_failure(exc):
    """What a failed connection test tells the page, never the exception text:
    PyMISP puts the server's response in it, and that server can be any host
    a URL points at, including one redirected to from the URL given."""
    if isinstance(exc, requests.exceptions.SSLError):
        return "The server's TLS certificate could not be verified."
    if isinstance(exc, requests.exceptions.Timeout):
        return "The server did not answer in time."
    if isinstance(exc, requests.exceptions.ConnectionError):
        return "Could not connect to the server."
    return "The server did not return a valid MISP response for this API key."


def test_scraper_misp():
    if not scraper_enabled():
        return {"ok": False, "configured": False, "url": "",
                "error": "No MISP scraper is configured."}
    return _test_connection(config.MISP_URL, config.MISP_KEY, config.MISP_VERIFYCERT)


def test_webapp_misp():
    return _test_connection(
        config.MISP_WEBAPP_URL, config.MISP_WEBAPP_KEY, config.MISP_WEBAPP_VERIFYCERT
    )


# ── Low-level helpers ─────────────────────────────────────────────────────────

def _make_event(info, extra_tags=None):
    e = MISPEvent()
    e.info = info
    # Default to "Your organisation only" (0); an admin can widen this from the
    # System config tab. Guard against a hand-edited config holding a bad value.
    dist = int(getattr(config, "MISP_EVENT_DISTRIBUTION", 0) or 0)
    e.distribution = dist if dist in (0, 1, 2, 3) else 0
    e.threat_level_id = 4
    e.analysis = 2
    for t in extra_tags or []:
        # extra_tags are TLP, admiralty-scale, and similar federation metadata -
        # intentionally not local so they sync to connected MISP instances.
        # zsazsa-namespace tags must never be embedded here (they would attach
        # globally); pass them as local_tags to _add_event instead.
        if str(t).startswith("zsazsa:"):
            logger.warning("zsazsa tag %s passed to _make_event; skipping (apply via _add_event)", t)
            continue
        e.add_tag(t)
    return e


def _tag_local(misp, event_uuid, tag_name):
    """Attach a tag to an event as a local tag, creating it first if needed.

    MISP attaches tags embedded in add_event globally even when the local flag
    is set on the MISPTag, so every zsazsa-namespace tag is applied here via the
    tag endpoint, which honours local correctly.
    """
    if not (event_uuid and tag_name):
        return
    r = misp.tag(event_uuid, tag_name, local=True)
    if isinstance(r, dict) and "errors" in r:
        _ensure_tag(misp, tag_name)
        _check(misp.tag(event_uuid, tag_name, local=True), f"tag {tag_name}")


def _add_event(misp, event, local_tags, label):
    """Create an event, then attach its zsazsa-namespace tags as local tags.
    An event whose tags could not be attached is deleted again: no zsazsa page
    would find it without them."""
    result = _check(misp.add_event(event, pythonify=True), f"create {label}")
    uuid = _event_uuid(result)
    if not uuid:
        raise RuntimeError(f"create {label}: missing UUID in MISP response")
    try:
        for name in local_tags:
            _tag_local(misp, uuid, name)
    except Exception:
        _delete_unfinished(misp, uuid, label)
        raise
    return result


# The workflow state of an alert's, an advisory's or a detection engineering
# request's event in MISP, for each of its review states. The taxonomy has no
# "pending review" or "approved".
_WORKFLOW_STATES = {"draft": "draft", "pending-review": "ongoing", "approved": "complete", "rejected": "rejected"}


def _sync_tlp_tag(misp, event, tlp):
    """Leave a product's event with the one TLP tag the product has.

    MISP shares an event by its tags, so a product whose TLP was changed on its
    form would otherwise leave MISP under the TLP it was created with. The new
    tag goes on first, and the old ones come off only once it has: the other way
    round, a refused tag left the event with no TLP at all. A refused tag
    raises, since the product then says one TLP and MISP shares it under another.
    """
    if not tlp:
        return
    wanted = f"tlp:{tlp}"
    current = [t.name for t in getattr(event, "tags", []) or [] if t.name.startswith("tlp:")]
    if wanted not in current:
        _check(misp.tag(event.uuid, wanted), f"tag {wanted}")
    for name in current:
        if name != wanted:
            r = misp.untag(event.uuid, name)
            if isinstance(r, dict) and "errors" in r:
                logger.warning("untag %s from %s: %s", name, event.uuid, r["errors"])


def _source_client(source_id: str):
    """The MISP a product's source event is on, when it is ours to tag, or None.

    A manual entry, and anything resolve_source_event() found on the webapp
    store itself, is ours to write to; any other server is not, so its events
    are left alone. An empty source_id means the scraper, which is where a
    product stored before the hint was recorded got its events.
    """
    source = event_state.source_of(source_id)
    if source == "manual":
        return _misp()
    if source != "scraper":
        return None
    return _scraper_misp() if scraper_enabled() else None


def _tag_scraper_event_as_product_source(src_uuid: str, product_label: str,
                                          misp_client=None, source_id: str = "") -> bool:
    """Tag a source event as having been used to create a product.

    Returns whether MISP accepted both changes, so a queue action does not
    report a refused write as successful. What went wrong is logged; see
    product_source_problem() for a caller that shows it.
    """
    problem = product_source_problem(src_uuid, product_label, misp_client, source_id)
    if problem:
        logger.warning("Could not tag source event %s: %s", src_uuid, problem)
    return not problem


def product_source_problem(src_uuid: str, product_label: str, misp_client=None, source_id: str = "") -> str:
    """Tag a source event as having been used to create a product, and say why
    it could not be, or "" when it was.

    Sets workflow state to 'ongoing' and adds a zsazsa:product tag. Events
    already in 'complete' keep their state.

    misp_client defaults to the MISP that source_id names (see _source_client).
    Pass a different client when the event lives on another MISP instance
    (configured server or manual source); that is an instruction to tag it
    there, and source_id is then ignored.
    """
    if not src_uuid:
        return "no event was named"
    try:
        client = misp_client or _source_client(source_id)
        if client is None:
            return f"its source {source_id or 'scraper'} is not configured"
        event = client.get_event(src_uuid, pythonify=True)
        if not event or isinstance(event, dict):
            return "MISP did not return the event: it was deleted, or this key may not read it"
        # A source is something collected. On the webapp MISP an id from a
        # product form could name one of zsazsa's own records instead.
        if _is_own_record(t.name for t in event.tags):
            return "it is a zsazsa record, not a collected event"
        current_wf = next(
            (tag.name for tag in (getattr(event, "tags", []) or [])
             if tag.name.startswith('workflow:state=')),
            None,
        )
        if current_wf != 'workflow:state="complete"':
            if not tagger.set_workflow_state(client, event, "ongoing"):
                return "MISP refused to change its workflow state"
        tag = f'zsazsa:product="{product_label}"'
        if not tagger.add_tag(client, src_uuid, tag):
            return f"MISP refused the tag {tag}"
        try:
            from webapp import collection_cache
            add_tags = [tag]
            remove_tags = []
            if current_wf != 'workflow:state="complete"':
                if current_wf:
                    remove_tags.append(current_wf)
                add_tags.append('workflow:state="ongoing"')
            collection_cache.patch_event_tags(src_uuid, add_tags, remove_tags)
        except Exception as exc:
            logger.warning("Could not patch cache for %s: %s", src_uuid, exc)
        return ""
    except Exception as exc:
        return f"MISP could not be asked: {exc}"


def _untag_product_source(src_uuid: str, product_label: str, source_id: str = "", reject=False) -> None:
    """Take a product type's tag off a source event no product of that type has.

    Its workflow state stays, as an analyst may have set it, or another product,
    unless ``reject`` says the analyst turned the event down: then an event still
    open is rejected, so the analyser does not propose it again. An event on
    another MISP server is not ours to change, so that decision is kept in zsazsa
    instead.
    """
    tag = f'zsazsa:product="{product_label}"'
    try:
        client = _source_client(source_id)
        if client is None:
            # Another server's event, or the scraper's on an installation that
            # has none any more.
            if reject and source_id not in ("", "scraper"):
                event_state.close(source_id, src_uuid,
                                  f"Removed by an analyst from a {product_label.replace('-', ' ')}")
            return
        event = client.get_event(src_uuid, pythonify=True)
        if not event or isinstance(event, dict):
            return
        names = {t.name for t in event.tags}
        added, removed = [], []
        if tag in names:
            client.untag(src_uuid, tag)
            removed.append(tag)
        if reject and names & tagger.OPEN_STATES and tagger.set_workflow_state(client, event, "rejected"):
            logger.info("Source event %s rejected: its %s turned it down", src_uuid, product_label)
            added.append('workflow:state="rejected"')
            removed += [name for name in names if name.startswith("workflow:state=")]
        if added or removed:
            from webapp import collection_cache
            collection_cache.patch_event_tags(src_uuid, added, removed)
    except Exception as exc:
        logger.warning("Could not untag source event %s: %s", src_uuid, exc)


def _read_again(source_id: str, uuid: str, action: str) -> None:
    """Have the analyser read a deleted product's source event again. The product
    is gone by now, so a failure here is logged, not raised to the route."""
    try:
        event_state.read_again(event_state.source_of(source_id), uuid, action)
    except sqlite3.Error as exc:
        logger.warning("Could not have the analyser read %s again: %s", uuid, exc)


def _retag_product_sources(product_label, before: dict, after: dict, sources_in_use, reject_removed=False,
                           read_again="") -> None:
    """Keep the tags on a product's source events level with its sources.

    ``before`` and ``after`` are its sources before and after a change, as
    {event UUID: source id}, and ``after`` is empty when it was deleted. A source
    it no longer has keeps the tag while another product of its type has it:
    ``sources_in_use`` returns those, and is only asked when one was removed.
    With ``reject_removed`` the analyst took that source out, and it is rejected.
    ``read_again`` is the analyser action to read such a source once more.
    """
    for uuid, source_id in after.items():
        if uuid not in before:
            _tag_scraper_event_as_product_source(uuid, product_label, source_id=source_id)
    removed = {uuid: source_id for uuid, source_id in before.items() if uuid not in after}
    if removed:
        try:
            in_use = sources_in_use()
        except Exception as exc:
            # The product is already saved or deleted. Keeping a tag too many is
            # the safe side; the route would otherwise report the change as failed.
            logger.warning("Could not read which events other %s products have, tags kept: %s", product_label, exc)
            return
        for uuid, source_id in removed.items():
            if uuid not in in_use:
                _untag_product_source(uuid, product_label, source_id, reject=reject_removed)
                if read_again:
                    _read_again(source_id, uuid, read_again)


def _sources_of(record) -> dict:
    """{source event UUID: source id} of an alert, an advisory or a detection request."""
    hints = getattr(record, "source_event_hints", None) or {}
    return {uuid: hints.get(uuid, "") for uuid in record.source_event_uuids}


def _briefing_sources(stories) -> dict:
    """{source event UUID: source id} of a briefing's stories, as dicts or as read back."""
    sources = {}
    for story in stories:
        story = story if isinstance(story, dict) else vars(story)
        if story.get("source_event_uuid"):
            sources[story["source_event_uuid"]] = story.get("source_id", "")
    return sources


def _build_obj(name):
    """Create a MISPObject, loading the local template if found.

    strict=False allows creation even when the template path is unreachable,
    which would otherwise raise UnknownMISPObjectError.
    """
    return MISPObject(name, misp_objects_path_custom=_OBJECTS_PATH, strict=False)


def _oa(obj, relation, value, **fields):
    """Add a text attribute to a MISPObject, skipping empty/None values.

    Always passes type='text' explicitly so attribute creation succeeds even
    when the template file cannot be read.
    """
    if value in (None, "", [], "[]"):
        return
    obj.add_attribute(relation, value=str(value), type="text", disable_correlation=True, **fields)


def _oa_json(obj, relation, lst):
    """Add a list field as a JSON-encoded text attribute."""
    if isinstance(lst, str):
        lst = [lst] if lst else []
    if lst:
        obj.add_attribute(relation, value=json.dumps(lst), type="text", disable_correlation=True)


def _record_data(record, fields, **overrides):
    """The write dict for an update, taken from a stored record.

    The record's object is written again whole on every change, so anything
    that rewrites it for one field (a review state, a status, a draft rule) has
    to write all the others back. Taking them from one list of fields instead
    of each caller spelling them out again is what keeps one from being dropped
    silently. `overrides` replaces the fields the caller is actually changing.
    Lists and dicts are copied so the caller's namespace is not changed under it.
    """
    data = {}
    for field in fields:
        value = getattr(record, field, None)
        if isinstance(value, list):
            value = list(value)
        elif isinstance(value, dict):
            value = dict(value)
        data[field] = value if value is not None else ""
    data.update(overrides)
    return data


def _obj_attr(obj, relation):
    if obj is None:
        return None
    attrs = obj.get_attributes_by_relation(relation)
    return attrs[0].value if attrs else None


def _obj_int(obj, relation, default):
    try:
        return int(_obj_attr(obj, relation))
    except (TypeError, ValueError):
        return default


def _get_obj(event, name):
    for o in event.objects:
        if o.name == name:
            return o
    return None


def _sync_object_attributes(misp, event, object_name, new_obj, label="object"):
    """Update an existing single-instance object in place, preserving history.

    The naive approach (delete the object, add a fresh one) wipes the MISP
    attribute history and clutters the event timeline. Instead this diffs the
    existing object against the freshly built ``new_obj`` and lets MISP do the
    minimal work: changed attributes are edited in place, new ones are added,
    and removed ones are soft-deleted. MISP itself skips attributes whose value
    did not change, so the event history only records real edits.

    Every zsazsa object stores at most one attribute per object_relation, so the
    diff is keyed on object_relation. Falls back to a plain add when the object
    does not exist yet.
    """
    old = _get_obj(event, object_name)
    if old is None:
        _check(misp.add_object(_event_ref(event), new_obj), f"add {label} object")
        return
    _update_object(misp, old, new_obj, label)


def _update_object(misp, old, new_obj, label="object"):
    """Edit old in place so it matches new_obj, as _sync_object_attributes does."""
    existing = {}
    for a in getattr(old, "attributes", []) or []:
        if getattr(a, "deleted", False):
            continue  # a soft-deleted attribute is already absent; ignore it
        existing.setdefault(a.object_relation, a)

    # Carry the existing object and attribute UUIDs onto the new object so MISP
    # edits matching attributes in place instead of creating duplicates.
    new_obj.uuid = old.uuid
    desired_relations = set()
    for a in getattr(new_obj, "attributes", []) or []:
        desired_relations.add(a.object_relation)
        old_attr = existing.get(a.object_relation)
        if old_attr is not None:
            a.uuid = old_attr.uuid
    _check(misp.update_object(new_obj), f"update {label} object")

    # Soft-delete attributes whose relation is no longer present.
    for relation, old_attr in existing.items():
        if relation not in desired_relations:
            _delete_attribute(misp, old_attr.uuid, f"delete {label} {relation}")


def _get_fp_attrs(event):
    return [a for a in event.attributes if a.comment == _FP_COMMENT]


def _parse_date(s):
    try:
        return date.fromisoformat(s) if s else None
    except ValueError:
        return None


def _parse_dt(s):
    try:
        return datetime.strptime(s, "%Y-%m-%d") if s else None
    except ValueError:
        return None


def published_today() -> str:
    """The date a list shows for an event MISP publishes now: _published_at
    reads the publish timestamp in UTC."""
    return datetime.now(timezone.utc).date().isoformat()


def _published_at(event):
    """When the MISP event was last published, or None if it never was.

    Normalised to a naive UTC datetime (PyMISP returns it timezone-aware) so the
    values sort consistently against each other and against a plain fallback.
    """
    ts = getattr(event, "publish_timestamp", None)
    if isinstance(ts, datetime):
        dt = ts
    else:
        try:
            epoch = int(ts)
        except (TypeError, ValueError):
            return None
        if epoch <= 0:
            return None
        dt = datetime.fromtimestamp(epoch, timezone.utc)
    if dt.year <= 1971:
        return None
    return dt.replace(tzinfo=None) if dt.tzinfo else dt


def _check(result, label="MISP"):
    if isinstance(result, dict) and "errors" in result:
        raise RuntimeError(f"{label}: {result['errors']}")
    return result


MISP_NOT_PUBLISHED = "MISP refused to publish the event, so it is not published there. Publish it in MISP; the log says why."


def publish_event(misp, event, label) -> bool:
    """Publish an event without MISP's alert e-mail, and say whether MISP did.

    Callers publish what they have just written, and editing an event
    unpublishes it, so a refusal comes back as False rather than an exception:
    a product is approved by then, and its delivery still has to go out.
    """
    try:
        reply = misp.publish(event, alert=False)
        failed = reply.get("errors") if isinstance(reply, dict) else None
    except Exception as exc:
        failed = exc
    if failed:
        logger.warning("MISP did not publish %s: %s", label, failed)
    return not failed


_KEY_CHECK_TIMEOUT_S = 5

# What zsazsa does with MISP_WEBAPP_KEY that a role can be without, and what
# stops working then. Site admin is not among them: the settings pages ask MISP
# for the role of whoever is logged in, with their own session.
_WEBAPP_KEY_PERMISSIONS = (
    ("perm_add", "create its records: stakeholders, requirements and products"),
    ("perm_modify", "change the records it created"),
    ("perm_modify_org", "change records another user of the organisation created, such as those saved with an earlier key"),
    ("perm_tagger", "tag events: TLP, workflow state and the zsazsa tags"),
    ("perm_tag_editor", "create a tag that is not in MISP yet"),
    ("perm_publish", "publish products in MISP"),
    ("perm_sync", "read the instance UUID that the session cookie name is made from"),
)


def key_is_read_only(role, version):
    """Whether a key is read-only, from its user's role and MISP's getVersion.

    /users/view/me answers with the role as it is stored, whatever the key.
    A read-only key loses every permission on each request instead, and
    getVersion reports a few of them as the request has them, so one the stored
    role grants and getVersion reports as off marks the key as read-only. One
    that an older MISP does not report is not counted.
    """
    return any(misp_session._role_grants(role, perm) and version.get(perm) is False
               for perm in ("perm_sync", "perm_sighting", "perm_galaxy_editor", "perm_analyst_data"))


def webapp_key_shortcomings():
    """What MISP_WEBAPP_KEY may not do, one line each; None when MISP cannot be asked."""
    try:
        # A client of its own, with a short timeout: the settings page is where
        # a wrong MISP address is put right, so it must not wait on that MISP.
        misp = PyMISP(config.MISP_WEBAPP_URL, config.MISP_WEBAPP_KEY,
                      config.MISP_WEBAPP_VERIFYCERT, timeout=_KEY_CHECK_TIMEOUT_S)
        me = misp.get_user("me")
        version = misp.misp_instance_version
    except Exception as exc:
        logger.warning("could not ask MISP what MISP_WEBAPP_KEY may do: %s", exc)
        return None
    if "errors" in me:
        return None
    role = me.get("Role") or {}
    if key_is_read_only(role, version):
        return ["The key is read-only, so zsazsa cannot store or change anything in MISP."]
    return [f"Without {perm}, zsazsa cannot {what}."
            for perm, what in _WEBAPP_KEY_PERMISSIONS if not misp_session._role_grants(role, perm)]


def _is_not_found(result) -> bool:
    """True when a MISP call failed only because the target no longer exists.

    PyMISP returns the HTTP error as a ``(status_code, body)`` tuple under the
    ``errors`` key, so a 404 here means the attribute or object is already gone.
    """
    if not isinstance(result, dict) or "errors" not in result:
        return False
    err = result["errors"]
    return isinstance(err, (list, tuple)) and bool(err) and err[0] == 404


def _delete_attribute(misp, attr_ref, label):
    """Delete an attribute, treating one that is already gone as done.

    MISP answers a delete of a missing attribute with a 404; that is the state
    the caller wanted, so only a real failure is raised.
    """
    result = misp.delete_attribute(attr_ref)
    if not _is_not_found(result):
        _check(result, label)


def _json_list(raw):
    if not raw:
        return []
    try:
        return json.loads(raw)
    except Exception:
        return []


def _json_list_or_str(raw):
    """Like _json_list but treats a bare string as a single-item list (migration aid)."""
    if not raw:
        return []
    try:
        result = json.loads(raw)
        return result if isinstance(result, list) else ([str(result)] if result else [])
    except Exception:
        return [raw] if raw.strip() else []


def _json_dict(raw):
    if not raw:
        return {}
    try:
        v = json.loads(raw)
        return v if isinstance(v, dict) else {}
    except Exception:
        return {}


SUBSCRIPTION_MODES = ["automated", "after-approval"]
DEFAULT_SUBSCRIPTION_MODE = "after-approval"


def _delete_unfinished(misp, uuid, label):
    """Delete an event just created whose object, report or attributes could
    not be written. A product left behind would count as the product of its
    source events, which would then never get one, or a new one on every try.
    A manual entry left behind would be a half-written copy next to the one
    the analyst saves on the next try."""
    try:
        _check(misp.delete_event(uuid), f"delete the unfinished {label}")
    except Exception as exc:
        logger.warning("Could not delete the unfinished %s %s: %s", label, uuid, exc)


def _event_ref(event):
    if isinstance(event, dict):
        ev = event.get("Event", event)
        return ev.get("id") or ev.get("uuid")
    return getattr(event, "id", None) or getattr(event, "uuid", None)


def _event_uuid(event):
    if isinstance(event, dict):
        ev = event.get("Event", event)
        return ev.get("uuid")
    return getattr(event, "uuid", None)


def _add_record(misp, event, tag, obj, label):
    """Create a record's event with its type tag and its object, and return its
    UUID. An event whose object could not be added is no record either, and is
    deleted again."""
    result = _add_event(misp, event, [tag], label)
    uuid = _event_uuid(result)
    try:
        _check(misp.add_object(_event_ref(result), obj), f"add {label} object")
    except Exception:
        _delete_unfinished(misp, uuid, label)
        raise
    return uuid


def _event_has_tag(event, tag_name: str) -> bool:
    return tag_name in {
        tag.name for tag in (getattr(event, "tags", []) or []) if getattr(tag, "name", "")
    }


def _is_event_id(value) -> bool:
    """Whether a value from a URL can name a MISP event: a UUID or a numeric id.

    Anything else, such as "review" from /products/vea/review, is no event, and
    asking MISP for it only puts its 404 in the log as an error.
    """
    value = str(value or "")
    return bool(_UUID_RE.fullmatch(value)) or value.isdigit()


def _is_record(event, object_name, tag):
    """Whether an event is a zsazsa record of one type: it has that type's
    zsazsa object or its tag. Either is enough, since flash intel alerts from
    older analyser runs have no object, and a tag renamed in the settings
    leaves older records with the one they were created with."""
    return _get_obj(event, object_name) is not None or _event_has_tag(event, tag)


def _zsazsa_event(uuid, object_name, tag):
    """The MISP event of the zsazsa record ``uuid``, or None when it is not one.

    Ids come straight from the URL, and MISP resolves numeric event ids as well,
    so nothing may show, change or delete an event with zsazsa's service key
    before it is known to be a record of the type asked for.
    """
    if not _is_event_id(uuid):
        return None
    event = _misp().get_event(uuid, pythonify=True)
    if isinstance(event, dict) or event is None or not _is_record(event, object_name, tag):
        return None
    return event


def _delete_record(uuid, object_name, tag, label, expected_state=None):
    """Delete a record's event with zsazsa's service key, never any other event,
    and return it as it was."""
    event = _zsazsa_event(uuid, object_name, tag)
    if event is None:
        raise ValueError(f"{label} {uuid} not found")
    if expected_state is not None:
        state = _obj_attr(_get_obj(event, object_name), "review-state")
        if state != expected_state:
            raise ValueError(f"{label} {uuid} is not {expected_state}; it was not deleted.")
    _check(_misp().delete_event(uuid), f"delete {label}")
    return event


def _replace_focus_points(req_uuid, focus_points):
    if not req_uuid:
        return
    misp = _misp()
    event = misp.get_event(req_uuid, pythonify=True)
    if isinstance(event, dict):
        return
    for old in _get_fp_attrs(event):
        _delete_attribute(misp, old.id, "delete focus point")
    for fp in focus_points or []:
        category = (fp.get("category") or "").strip()
        value = (fp.get("value") or "").strip()
        if category and value:
            add_focus_point(req_uuid, category, value)


# ── Namespace builders ────────────────────────────────────────────────────────

def _fp_ns(attr):
    # Split off a third part rather than read it: a focus point saved while
    # they had notes is "category|value|notes", and the note is not used.
    parts = attr.value.split("|", 2)
    return SimpleNamespace(
        id=attr.uuid,
        uuid=attr.uuid,
        category=parts[0] if len(parts) > 0 else "",
        value=parts[1] if len(parts) > 1 else attr.value,
    )


def _stakeholder_ns(event):
    uuid = event.uuid
    obj = _get_obj(event, "zsazsa-stakeholder")
    event_date = event.date
    created_at = _parse_dt(event_date.isoformat() if event_date else None)
    contacts = _json_list(_obj_attr(obj, "contacts"))
    if not contacts:
        # migrate old single-value fields into the new structure
        old_email = _obj_attr(obj, "email") or ""
        old_contact = _obj_attr(obj, "contact") or ""
        if old_email:
            contacts.append({"type": "Email", "value": old_email, "preferred": True})
        if old_contact:
            contacts.append({"type": "Other", "value": old_contact, "preferred": False})
    # The lists and the distribution picker link this with mailto, so it is an
    # e-mail contact even when the preferred one is a phone number.
    preferred = next((c for c in contacts if c.get("type") == "Email" and c.get("preferred")), None)
    email_contact = next((c for c in contacts if c.get("type") == "Email"), None)
    display_email = (preferred or email_contact or {}).get("value", "")
    return SimpleNamespace(
        id=uuid,
        uuid=uuid,
        misp_url=f"{config.MISP_WEBAPP_URL}/events/view/{uuid}",
        history_url=f"{config.MISP_WEBAPP_URL}/audit_logs/eventIndex/{uuid}",
        name=_obj_attr(obj, "name") or "",
        # Under the name the form offers, as recipients are matched: a role
        # saved by an older version may be spelt "soc" or "IR".
        role=_canonical_role(_obj_attr(obj, "role")),
        organization=_obj_attr(obj, "organization") or "",
        stakeholder_type=_obj_attr(obj, "stakeholder-type") or "External",
        contacts=contacts,
        email=display_email,
        tlp_clearance=_obj_attr(obj, "tlp-clearance") or "amber",
        products=_json_list(_obj_attr(obj, "products")),
        product_modes=_json_dict(_obj_attr(obj, "product-modes")),
        notification_channels=_json_list(_obj_attr(obj, "notification-channels")),
        notes=_obj_attr(obj, "notes") or "",
        influence=_obj_int(obj, "influence", 5),
        interest=_obj_int(obj, "interest", 5),
        engagement_strategy=_obj_attr(obj, "engagement-strategy") or "",
        created_at=created_at,
    )


def _pir_ns(event):
    uuid = event.uuid
    obj = _get_obj(event, "zsazsa-pir")

    owner_uuid = _obj_attr(obj, "owner-uuid") or ""
    owner_name = _obj_attr(obj, "owner-name") or ""
    owner_role = _obj_attr(obj, "owner-role") or ""

    owner_stakeholder = None
    if owner_uuid:
        owner_stakeholder = SimpleNamespace(
            id=owner_uuid, uuid=owner_uuid, name=owner_name, role=owner_role,
        )

    fps = [_fp_ns(a) for a in _get_fp_attrs(event)]
    event_date = event.date
    return SimpleNamespace(
        id=uuid,
        uuid=uuid,
        misp_url=f"{config.MISP_WEBAPP_URL}/events/view/{uuid}",
        history_url=f"{config.MISP_WEBAPP_URL}/audit_logs/eventIndex/{uuid}",
        pir_id=_obj_attr(obj, "pir-id") or "",
        question=_obj_attr(obj, "question") or "",
        context=_obj_attr(obj, "context") or "",
        intel_level=_json_list_or_str(_obj_attr(obj, "intel-level")),
        owner_id=owner_uuid,
        owner_uuid=owner_uuid,
        owner_name=owner_name,
        owner_role=owner_role,
        owner_stakeholder=owner_stakeholder,
        owner_display=owner_name,
        priority=_obj_attr(obj, "priority") or REQUIREMENT_DEFAULTS["pir"]["priority"],
        status=_obj_attr(obj, "status") or "Pending",
        time_sensitivity=_obj_attr(obj, "time-sensitivity") or "",
        geographic_scope=_json_list(_obj_attr(obj, "geographic-scope")),
        time_frame=_obj_attr(obj, "time-frame") or "",
        threat_types=_json_list(_obj_attr(obj, "threat-types")),
        threat_actors=_json_list(_obj_attr(obj, "threat-actors")),
        sectors=_json_list(_obj_attr(obj, "sectors")),
        out_of_scope=_json_list(_obj_attr(obj, "out-of-scope")),
        technology=_json_list(_obj_attr(obj, "technology")),
        vendor=_json_list(_obj_attr(obj, "vendor")),
        incident=_json_list(_obj_attr(obj, "incident")),
        campaign=_json_list(_obj_attr(obj, "campaign")),
        collection_sources=_json_list(_obj_attr(obj, "collection-sources")),
        output_format=_json_list(_obj_attr(obj, "output-format")),
        distribution=_json_list(_obj_attr(obj, "distribution")),
        resolution_note=_obj_attr(obj, "resolution-note") or "",
        decision_supported=_obj_attr(obj, "decision-supported") or "",
        decision_maker=_json_list_or_str(_obj_attr(obj, "decision-maker")),
        consequence=_json_list_or_str(_obj_attr(obj, "consequence")),
        deadline=_obj_attr(obj, "deadline") or "",
        priority_justification=_obj_attr(obj, "priority-justification") or "",
        sub_questions=_json_list(_obj_attr(obj, "sub-questions")),
        next_review=_parse_date(_obj_attr(obj, "next-review")),
        intake_status=_obj_attr(obj, "intake-status") or "submitted",
        acknowledged_at=_obj_attr(obj, "acknowledged-at") or "",
        acknowledged_by=_obj_attr(obj, "acknowledged-by") or "",
        triaged_at=_obj_attr(obj, "triaged-at") or "",
        triaged_by=_obj_attr(obj, "triaged-by") or "",
        decision_at=_obj_attr(obj, "decision-at") or "",
        decision_by=_obj_attr(obj, "decision-by") or "",
        rejection_reason=_obj_attr(obj, "rejection-reason") or "",
        deferral_reason=_obj_attr(obj, "deferral-reason") or "",
        linked_pir_uuid=_obj_attr(obj, "linked-pir-uuid") or "",
        linked_gir_uuids=_json_list(_obj_attr(obj, "linked-gir-uuids")),
        mitre_attack_techniques=_json_list(_obj_attr(obj, "mitre-attack-techniques")),
        triage_checklist=_json_list(_obj_attr(obj, "triage-checklist")),
        creator=_obj_attr(obj, "creator") or "",
        created_at=_parse_dt(event_date.isoformat() if event_date else None),
        focus_points=fps,
    )


def _gir_ns(event):
    uuid = event.uuid
    obj = _get_obj(event, "zsazsa-gir")

    owner_uuid = _obj_attr(obj, "owner-uuid") or ""
    owner_name = _obj_attr(obj, "owner-name") or ""
    owner_role = _obj_attr(obj, "owner-role") or ""

    owner_stakeholder = None
    if owner_uuid:
        owner_stakeholder = SimpleNamespace(
            id=owner_uuid, uuid=owner_uuid, name=owner_name, role=owner_role,
        )

    fps = [_fp_ns(a) for a in _get_fp_attrs(event)]
    event_date = event.date
    return SimpleNamespace(
        id=uuid,
        uuid=uuid,
        misp_url=f"{config.MISP_WEBAPP_URL}/events/view/{uuid}",
        history_url=f"{config.MISP_WEBAPP_URL}/audit_logs/eventIndex/{uuid}",
        gir_id=_obj_attr(obj, "gir-id") or "",
        topic=_obj_attr(obj, "topic") or "",
        description=_obj_attr(obj, "description") or "",
        owner_id=owner_uuid,
        owner_uuid=owner_uuid,
        owner_name=owner_name,
        owner_role=owner_role,
        owner_stakeholder=owner_stakeholder,
        owner_display=owner_name,
        status=_obj_attr(obj, "status") or "Active",
        review_cycle=_obj_attr(obj, "review-cycle") or REQUIREMENT_DEFAULTS["gir"]["review_cycle"],
        collection_sources=_json_list(_obj_attr(obj, "collection-sources")),
        geographic_scope=_json_list(_obj_attr(obj, "geographic-scope")),
        sectors=_json_list(_obj_attr(obj, "sectors")),
        threat_types=_json_list(_obj_attr(obj, "threat-types")),
        threat_actors=_json_list(_obj_attr(obj, "threat-actors")),
        out_of_scope=_json_list(_obj_attr(obj, "out-of-scope")),
        technology=_json_list(_obj_attr(obj, "technology")),
        vendor=_json_list(_obj_attr(obj, "vendor")),
        incident=_json_list(_obj_attr(obj, "incident")),
        campaign=_json_list(_obj_attr(obj, "campaign")),
        output_format=_json_list(_obj_attr(obj, "output-format")),
        distribution=_json_list(_obj_attr(obj, "distribution")),
        deadline=_obj_attr(obj, "deadline") or "",
        priority_justification=_obj_attr(obj, "priority-justification") or "",
        sub_questions=_json_list(_obj_attr(obj, "sub-questions")),
        next_review=_parse_date(_obj_attr(obj, "next-review")),
        intel_level=_json_list_or_str(_obj_attr(obj, "intel-level")),
        mitre_attack_techniques=_json_list(_obj_attr(obj, "mitre-attack-techniques")),
        creator=_obj_attr(obj, "creator") or "",
        created_at=_parse_dt(event_date.isoformat() if event_date else None),
        focus_points=fps,
    )


# ── Object builders ───────────────────────────────────────────────────────────

def _stakeholder_obj(data):
    obj = _build_obj("zsazsa-stakeholder")
    _oa(obj, "name", data.get("name"))
    _oa(obj, "role", data.get("role"))
    _oa(obj, "organization", data.get("organization"))
    _oa(obj, "stakeholder-type", data.get("stakeholder_type", "External"))
    _oa_json(obj, "contacts", data.get("contacts", []))
    _oa(obj, "tlp-clearance", data.get("tlp_clearance", "amber"))
    _oa_json(obj, "products", data.get("products", []))
    _oa_json(obj, "product-modes", data.get("product_modes", {}))
    _oa_json(obj, "notification-channels", data.get("notification_channels", []))
    _oa(obj, "notes", data.get("notes"))
    _oa(obj, "influence", data.get("influence", 5))
    _oa(obj, "interest", data.get("interest", 5))
    _oa(obj, "engagement-strategy", data.get("engagement_strategy"))
    return obj


def _pir_obj(data):
    obj = _build_obj("zsazsa-pir")
    _oa(obj, "pir-id", data.get("pir_id"))
    _oa(obj, "question", data.get("question"))
    _oa(obj, "context", data.get("context"))
    _oa_json(obj, "intel-level", data.get("intel_level", []))
    _oa(obj, "owner-uuid", data.get("owner_uuid"))
    _oa(obj, "owner-name", data.get("owner_name"))
    _oa(obj, "owner-role", data.get("owner_role"))
    _oa(obj, "priority", data.get("priority", REQUIREMENT_DEFAULTS["pir"]["priority"]))
    _oa(obj, "status", data.get("status", "Pending"))
    _oa(obj, "time-sensitivity", data.get("time_sensitivity"))
    _oa_json(obj, "geographic-scope", data.get("geographic_scope", []))
    _oa(obj, "time-frame", data.get("time_frame"))
    _oa_json(obj, "threat-types", data.get("threat_types", []))
    _oa_json(obj, "threat-actors", data.get("threat_actors", []))
    _oa_json(obj, "sectors", data.get("sectors", []))
    _oa_json(obj, "out-of-scope", data.get("out_of_scope", []))
    _oa_json(obj, "technology", data.get("technology", []))
    _oa_json(obj, "vendor", data.get("vendor", []))
    _oa_json(obj, "incident", data.get("incident", []))
    _oa_json(obj, "campaign", data.get("campaign", []))
    _oa_json(obj, "collection-sources", data.get("collection_sources", []))
    _oa_json(obj, "output-format", data.get("output_format", []))
    _oa_json(obj, "distribution", data.get("distribution", []))
    _oa(obj, "resolution-note", data.get("resolution_note"))
    _oa(obj, "decision-supported", data.get("decision_supported"))
    _oa_json(obj, "decision-maker", data.get("decision_maker", []))
    _oa_json(obj, "consequence", data.get("consequence", []))
    _oa(obj, "deadline", data.get("deadline"))
    _oa(obj, "priority-justification", data.get("priority_justification"))
    _oa_json(obj, "sub-questions", data.get("sub_questions", []))
    _oa(obj, "next-review", data.get("next_review"))
    _oa(obj, "intake-status", data.get("intake_status", "submitted"))
    _oa(obj, "acknowledged-at", data.get("acknowledged_at"))
    _oa(obj, "acknowledged-by", data.get("acknowledged_by"))
    _oa(obj, "triaged-at", data.get("triaged_at"))
    _oa(obj, "triaged-by", data.get("triaged_by"))
    _oa(obj, "decision-at", data.get("decision_at"))
    _oa(obj, "decision-by", data.get("decision_by"))
    _oa(obj, "rejection-reason", data.get("rejection_reason"))
    _oa(obj, "deferral-reason", data.get("deferral_reason"))
    _oa(obj, "linked-pir-uuid", data.get("linked_pir_uuid"))
    _oa_json(obj, "linked-gir-uuids", data.get("linked_gir_uuids", []))
    _oa_json(obj, "mitre-attack-techniques", data.get("mitre_attack_techniques", []))
    _oa_json(obj, "triage-checklist", data.get("triage_checklist", []))
    _oa(obj, "creator", data.get("creator"))
    return obj


def _gir_obj(data):
    obj = _build_obj("zsazsa-gir")
    _oa(obj, "gir-id", data.get("gir_id"))
    _oa(obj, "topic", data.get("topic"))
    _oa(obj, "description", data.get("description"))
    _oa(obj, "owner-uuid", data.get("owner_uuid"))
    _oa(obj, "owner-name", data.get("owner_name"))
    _oa(obj, "owner-role", data.get("owner_role"))
    _oa(obj, "status", data.get("status", "Active"))
    _oa(obj, "review-cycle", data.get("review_cycle", REQUIREMENT_DEFAULTS["gir"]["review_cycle"]))
    _oa_json(obj, "collection-sources", data.get("collection_sources", []))
    _oa_json(obj, "geographic-scope", data.get("geographic_scope", []))
    _oa_json(obj, "sectors", data.get("sectors", []))
    _oa_json(obj, "threat-types", data.get("threat_types", []))
    _oa_json(obj, "threat-actors", data.get("threat_actors", []))
    _oa_json(obj, "out-of-scope", data.get("out_of_scope", []))
    _oa_json(obj, "technology", data.get("technology", []))
    _oa_json(obj, "vendor", data.get("vendor", []))
    _oa_json(obj, "incident", data.get("incident", []))
    _oa_json(obj, "campaign", data.get("campaign", []))
    _oa_json(obj, "output-format", data.get("output_format", []))
    _oa_json(obj, "distribution", data.get("distribution", []))
    _oa(obj, "deadline", data.get("deadline"))
    _oa(obj, "priority-justification", data.get("priority_justification"))
    _oa_json(obj, "sub-questions", data.get("sub_questions", []))
    _oa(obj, "next-review", data.get("next_review"))
    _oa_json(obj, "intel-level", data.get("intel_level", []))
    _oa_json(obj, "mitre-attack-techniques", data.get("mitre_attack_techniques", []))
    _oa(obj, "creator", data.get("creator"))
    return obj


# ── Sequential ID generation ──────────────────────────────────────────────────

# The number in an id as zsazsa writes it: plain digits, and six at most, which
# is decades of records. int() alone would also read "+5", "1_000" and digits of
# other scripts.
_SEQUENCE_NUMBER_RE = re.compile(r"[0-9]{1,6}")


def _scan_max_sequence(misp, tag, prefix, strict=False):
    """Return the highest existing {prefix}-NNN sequence number, scanning event titles.

    Known limitation: the sequence is derived from event info titles. If a title
    is manually edited or the prefix format changes, the scan may produce a
    duplicate or restart from 0. Deleting the most recent record lowers the
    result too, which is why a create takes its number from the counter in
    _reserve_sequence_id rather than from this scan alone: an id already sent to
    a stakeholder must not come back attached to something else.

    These titles are written by whoever can tag an event in MISP, so a number
    longer than any id zsazsa gives out is skipped rather than taken as the
    highest. Taken, it would move the counter as far as it says, and one past
    what SQLite can store would fail every create of that type.

    With ``strict``, as a create asks, a search that failed or stopped short
    raises: the counter may be new, and a part of the titles would hand out an
    id a record already has.
    """
    events = _search_all(misp, strict=strict, tags=[tag], metadata=True, pythonify=True)
    if not events or isinstance(events, dict):
        return 0
    max_n = 0
    for e in events:
        for token in (e.info or "").split():
            clean = token.rstrip(":")
            if not clean.startswith(prefix + "-"):
                continue
            number = clean[len(prefix) + 1:]
            if _SEQUENCE_NUMBER_RE.fullmatch(number):
                max_n = max(max_n, int(number))
            elif number.isascii() and number.isdigit():
                logger.warning("ignoring %s in the title of MISP event %s: longer than any id zsazsa "
                               "gives out", clean[:40], e.uuid)
    return max_n


def _sequence_id(misp, tag, prefix, existing):
    """Return `existing` if it is set, else the next free {prefix}-NNN id.

    A suggestion only: nothing is claimed, so two callers can be handed the
    same id. Creates go through _reserve_sequence_id instead.
    """
    existing = (existing or "").strip()
    if existing:
        return existing
    return f"{prefix}-{_scan_max_sequence(misp, tag, prefix) + 1:03d}"


def _reserve_sequence_id(misp, tag, prefix, existing):
    """Return `existing` if it is set, else claim the next {prefix}-NNN id.

    The number comes from a counter in the local database, seeded from the
    highest id already in MISP, so two creates at the same time (in one process
    or across workers) cannot end up with the same id. A claimed number is
    consumed even if the MISP write that follows fails, leaving a gap in the
    sequence rather than a duplicate.
    """
    existing = (existing or "").strip()
    if existing:
        return existing
    number = next_sequence_value(prefix, _scan_max_sequence(misp, tag, prefix, strict=True))
    return f"{prefix}-{number:03d}"


def _next_id(tag, prefix):
    return _sequence_id(_misp(), tag, prefix, "")


def next_pir_id():
    return _next_id(config.TAG_PIR, "PIR")


def next_gir_id():
    return _next_id(config.TAG_GIR, "GIR")


# ── Stakeholder CRUD ──────────────────────────────────────────────────────────

def list_stakeholders(strict=False):
    result = [_stakeholder_ns(e) for e in _tagged_events(config.TAG_STAKEHOLDER, strict)]
    result.sort(key=lambda s: s.name.lower())
    return result


def get_stakeholder(uuid):
    event = _zsazsa_event(uuid, "zsazsa-stakeholder", config.TAG_STAKEHOLDER)
    return None if event is None else _stakeholder_ns(event)


def create_stakeholder(data):
    misp = _misp()
    event = _make_event(f"[zsazsa:stakeholder] {data['name']}")
    return _add_record(misp, event, config.TAG_STAKEHOLDER, _stakeholder_obj(data), "stakeholder")


def update_stakeholder(uuid, data):
    """Save the form over an existing stakeholder.

    A stakeholder that has gone is not created again: PIRs, GIRs and
    distribution lists point at its UUID, and a new event would have another.
    """
    event = _zsazsa_event(uuid, "zsazsa-stakeholder", config.TAG_STAKEHOLDER)
    if event is None:
        raise ValueError(f"stakeholder {uuid} not found")
    misp = _misp()
    _sync_object_attributes(misp, event, "zsazsa-stakeholder", _stakeholder_obj(data), "stakeholder")
    _check(misp.update_event({"Event": {"id": event.id, "info": f"[zsazsa:stakeholder] {data['name']}"}}),
           "rename stakeholder")


def delete_stakeholder(uuid):
    """Delete a stakeholder, unless a PIR, GIR or RFI still names it as owner.

    Owners are kept by UUID, and ``uuid`` may be the event's numeric id, so the
    check goes by the UUID of the event it names.
    """
    event = _zsazsa_event(uuid, "zsazsa-stakeholder", config.TAG_STAKEHOLDER)
    if event is None:
        raise ValueError(f"stakeholder {uuid} not found")
    owned = records_owned_by_stakeholders(strict=True).get(event.uuid)
    if owned:
        raise ValueError(f"it owns {', '.join(owned)}")
    _check(_misp().delete_event(event.uuid), "delete stakeholder")


def rename_subscription_product(old_name: str, new_name: str, apply: bool = False) -> list[str]:
    """Rename a product across every stakeholder's subscriptions.

    Rewrites the product in both the ``products`` list and the ``product-modes``
    keys stored on the stakeholder object. Returns the names of affected
    stakeholders. Only writes to MISP when ``apply`` is True (dry-run otherwise).
    """
    misp = _misp()
    events = _search_all(misp, tags=[config.TAG_STAKEHOLDER], pythonify=True)
    if not events or isinstance(events, dict):
        return []
    affected = []
    for event in events:
        obj = _get_obj(event, "zsazsa-stakeholder")
        if obj is None:
            continue
        touched = False
        for attr in (getattr(obj, "attributes", []) or []):
            relation = getattr(attr, "object_relation", "")
            attr_changed = False
            if relation == "products":
                products = _json_list(attr.value)
                if old_name in products:
                    attr.value = json.dumps([new_name if p == old_name else p for p in products])
                    attr_changed = True
            elif relation == "product-modes":
                modes = _json_dict(attr.value)
                if old_name in modes:
                    modes[new_name] = modes.pop(old_name)
                    attr.value = json.dumps(modes)
                    attr_changed = True
            if attr_changed:
                touched = True
                if apply:
                    misp.update_attribute(attr)
        if touched:
            affected.append(_obj_attr(obj, "name") or _event_uuid(event) or "?")
    return affected


# ── PIR CRUD ──────────────────────────────────────────────────────────────────

def list_selectable_pirs(*linked_uuids, strict=False):
    """The PIRs a product may be linked to, newest intake state respected.

    A PIR that is still in intake has not been agreed yet, so a product must not
    claim to answer it. The one exception is a PIR the product is already linked
    to: it stays in the list whatever its status has become, or reopening an
    older product and saving it would quietly drop the link. ``strict`` is as
    for list_pirs().
    """
    return [p for p in list_pirs(strict=strict) if p.status == "Active" or p.uuid in linked_uuids]


def list_pirs(strict=False):
    events = _tagged_events(config.TAG_PIR, strict)
    result = [_pir_ns(e) for e in events]
    result.sort(key=lambda p: p.pir_id)
    return result


def get_pir(uuid):
    event = _zsazsa_event(uuid, "zsazsa-pir", config.TAG_PIR)
    return None if event is None else _pir_ns(event)


def create_pir(data):
    # Mutate the caller's dict in place (don't rebind) so the pir_id allocated
    # below is visible to the caller for the confirmation message.
    data.setdefault("intake_status", "submitted")
    data["creator"] = misp_session.current_user_email()
    misp = _misp()
    data["pir_id"] = _reserve_sequence_id(misp, config.TAG_PIR, "PIR", data.get("pir_id"))
    event = _make_event(f"[zsazsa:pir] {data['pir_id']}")
    for t in _build_scope_tags(data):
        event.add_tag(t)
    req_uuid = _add_record(misp, event, config.TAG_PIR, _pir_obj(data), "PIR")
    _replace_focus_points(req_uuid, data.get("focus_points", []))
    return req_uuid


def update_pir(uuid, data):
    """Save ``data`` over an existing PIR.

    A PIR that has gone is not created again: products, RFIs and stakeholders
    point at its UUID, and a new event would have another.
    """
    event = _zsazsa_event(uuid, "zsazsa-pir", config.TAG_PIR)
    if event is None:
        raise ValueError(f"PIR {uuid} not found")
    misp = _misp()
    old = _get_obj(event, "zsazsa-pir")
    if old:
        data["creator"] = _obj_attr(old, "creator") or ""
    _sync_object_attributes(misp, event, "zsazsa-pir", _pir_obj(data), "PIR")
    # Only when the caller sent them: saving the form replaces the scope items,
    # but a status change or a Kanban move posts none and must not wipe them.
    if "focus_points" in data:
        _replace_focus_points(uuid, data["focus_points"])
    _apply_scope_tags(misp, uuid, data, new_info=f"[zsazsa:pir] {data['pir_id']}")


def delete_pir(uuid):
    _delete_record(uuid, "zsazsa-pir", config.TAG_PIR, "PIR")


def update_pir_intake(uuid, intake_status, reason=None, linked_pir_uuid=None, checklist=None):
    """Update intake workflow fields without touching content fields.

    Focus points are preserved explicitly because _pir_data_from_ns leaves them out.
    """
    event = _zsazsa_event(uuid, "zsazsa-pir", config.TAG_PIR)
    if event is None:
        raise RuntimeError(f"PIR event {uuid} not found")
    pir = _pir_ns(event)
    data = _pir_data_from_ns(pir)
    today = date.today().isoformat()
    user = misp_session.current_user_email()
    data["intake_status"] = intake_status
    if intake_status == "acknowledged":
        data["acknowledged_at"] = today
        data["acknowledged_by"] = user
    elif intake_status == "triaged":
        data["triaged_at"] = today
        data["triaged_by"] = user
    elif intake_status in ("approved", "rejected", "deferred", "merged"):
        data["decision_at"] = today
        data["decision_by"] = user
        if intake_status == "approved":
            data["status"] = "Active"
        elif intake_status == "merged":
            data["status"] = "Retired"
    if reason:
        if intake_status == "rejected":
            data["rejection_reason"] = reason
        elif intake_status == "deferred":
            data["deferral_reason"] = reason
    if linked_pir_uuid:
        data["linked_pir_uuid"] = linked_pir_uuid
    if checklist is not None:
        data["triage_checklist"] = checklist
    update_pir(uuid, data)


# ── GIR CRUD ──────────────────────────────────────────────────────────────────

def list_girs(strict=False):
    events = _tagged_events(config.TAG_GIR, strict)
    result = [_gir_ns(e) for e in events]
    result.sort(key=lambda g: g.gir_id)
    return result


def get_gir(uuid):
    event = _zsazsa_event(uuid, "zsazsa-gir", config.TAG_GIR)
    return None if event is None else _gir_ns(event)


def create_gir(data):
    data["creator"] = misp_session.current_user_email()
    misp = _misp()
    data["gir_id"] = _reserve_sequence_id(misp, config.TAG_GIR, "GIR", data.get("gir_id"))
    event = _make_event(f"[zsazsa:gir] {data['gir_id']}: {data.get('topic', '')}")
    for t in _build_scope_tags(data):
        event.add_tag(t)
    uuid = _add_record(misp, event, config.TAG_GIR, _gir_obj(data), "GIR")
    _replace_focus_points(uuid, data.get("focus_points", []))
    return uuid


def update_gir(uuid, data):
    """Save ``data`` over an existing GIR, which is not created again when it
    has gone, as for a PIR.

    Scope items are replaced only when the caller sends them, as for a PIR: the
    edit form posts every scope list, a status change posts none and leaves them
    alone.
    """
    event = _zsazsa_event(uuid, "zsazsa-gir", config.TAG_GIR)
    if event is None:
        raise ValueError(f"GIR {uuid} not found")
    misp = _misp()
    old = _get_obj(event, "zsazsa-gir")
    if old:
        data["creator"] = _obj_attr(old, "creator") or ""
    _sync_object_attributes(misp, event, "zsazsa-gir", _gir_obj(data), "GIR")
    if "focus_points" in data:
        _replace_focus_points(uuid, data["focus_points"])
    topic = data.get("topic", "")
    gir_id = data.get("gir_id", "")
    _apply_scope_tags(misp, uuid, data, new_info=f"[zsazsa:gir] {gir_id}: {topic}")


def delete_gir(uuid):
    _delete_record(uuid, "zsazsa-gir", config.TAG_GIR, "GIR")


# ── Focus points ──────────────────────────────────────────────────────────────

def sync_scope_tags_from_store(event_uuid: str):
    """Re-apply scope galaxy tags from the current PIR/GIR object state.

    Called after inline scope edits (focus point add/delete/sync) so galaxy
    tags stay in sync when the user doesn't go through the full edit form.
    """
    misp = _misp()
    event = misp.get_event(event_uuid, pythonify=True)
    if isinstance(event, dict) or event is None:
        logger.warning("sync_scope_tags_from_store: could not fetch event %s", event_uuid)
        return
    pir_obj = _get_obj(event, "zsazsa-pir")
    gir_obj = _get_obj(event, "zsazsa-gir")
    obj = pir_obj or gir_obj
    if obj is None:
        return
    data = {
        "geographic_scope": _json_list(_obj_attr(obj, "geographic-scope")),
        "sectors": _json_list(_obj_attr(obj, "sectors")),
        "threat_actors": _json_list(_obj_attr(obj, "threat-actors")),
    }
    _apply_scope_tags(misp, event_uuid, data, _event=event)


def add_focus_point(req_uuid, category, value):
    misp = _misp()
    attr = {
        "type": "text",
        "category": "Other",
        "value": f"{category}|{value}",
        "comment": _FP_COMMENT,
        "to_ids": False,
    }
    result = _check(misp.add_attribute(req_uuid, attr, pythonify=True), "add focus point")
    return result.uuid


# Map a focus point category back to the PIR/GIR object scope relation. Every
# category the detail page offers is here, so a scope item is the same thing
# wherever it was typed: it shows on the requirement, it is matched against
# events, and it reaches the notification.
_FP_CATEGORY_TO_RELATION = {
    "Geography": "geographic-scope",
    "Sector": "sectors",
    "Threat Actor": "threat-actors",
    "Threat Type": "threat-types",
    "Technology": "technology",
    "Vendor": "vendor",
    "Incident": "incident",
    "Campaign": "campaign",
}
_RELATION_TO_FP_CATEGORY = {v: k for k, v in _FP_CATEGORY_TO_RELATION.items()}

# Categories backed by a MISP galaxy.
GALAXY_FP_CATEGORIES = {"Geography", "Sector", "Threat Actor"}


def _pir_data_from_ns(ns):
    return {
        "pir_id": ns.pir_id, "question": ns.question, "context": ns.context,
        "intel_level": ns.intel_level, "owner_uuid": ns.owner_uuid,
        "owner_name": ns.owner_name, "owner_role": getattr(ns, "owner_role", "") or "",
        "priority": ns.priority, "status": ns.status,
        "time_sensitivity": ns.time_sensitivity,
        "geographic_scope": list(ns.geographic_scope),
        "time_frame": ns.time_frame,
        "threat_types": list(ns.threat_types),
        "threat_actors": list(ns.threat_actors),
        "sectors": list(ns.sectors),
        "out_of_scope": list(ns.out_of_scope),
        "technology": list(getattr(ns, "technology", []) or []),
        "vendor": list(getattr(ns, "vendor", []) or []),
        "incident": list(getattr(ns, "incident", []) or []),
        "campaign": list(getattr(ns, "campaign", []) or []),
        "collection_sources": list(ns.collection_sources),
        "output_format": list(ns.output_format) if isinstance(ns.output_format, list) else ([ns.output_format] if ns.output_format else []),
        "distribution": list(ns.distribution),
        "resolution_note": ns.resolution_note,
        "decision_supported": ns.decision_supported,
        "decision_maker": ns.decision_maker,
        "consequence": ns.consequence,
        "deadline": getattr(ns, "deadline", "") or "",
        "priority_justification": getattr(ns, "priority_justification", "") or "",
        "sub_questions": list(getattr(ns, "sub_questions", []) or []),
        "next_review": ns.next_review.isoformat() if ns.next_review else "",
        "intake_status": getattr(ns, "intake_status", "submitted") or "submitted",
        "acknowledged_at": getattr(ns, "acknowledged_at", "") or "",
        "acknowledged_by": getattr(ns, "acknowledged_by", "") or "",
        "triaged_at": getattr(ns, "triaged_at", "") or "",
        "triaged_by": getattr(ns, "triaged_by", "") or "",
        "decision_at": getattr(ns, "decision_at", "") or "",
        "decision_by": getattr(ns, "decision_by", "") or "",
        "rejection_reason": getattr(ns, "rejection_reason", "") or "",
        "deferral_reason": getattr(ns, "deferral_reason", "") or "",
        "linked_pir_uuid": getattr(ns, "linked_pir_uuid", "") or "",
        "linked_gir_uuids": list(getattr(ns, "linked_gir_uuids", []) or []),
        "triage_checklist": list(getattr(ns, "triage_checklist", []) or []),
        "mitre_attack_techniques": list(getattr(ns, "mitre_attack_techniques", []) or []),
    }


def _gir_data_from_ns(ns):
    return {
        "gir_id": ns.gir_id, "topic": ns.topic, "description": ns.description,
        "owner_uuid": ns.owner_uuid, "owner_name": ns.owner_name,
        "owner_role": getattr(ns, "owner_role", "") or "",
        "status": ns.status, "review_cycle": ns.review_cycle,
        "collection_sources": list(ns.collection_sources),
        "geographic_scope": list(ns.geographic_scope),
        "sectors": list(ns.sectors),
        "threat_types": list(ns.threat_types),
        "threat_actors": list(ns.threat_actors),
        "out_of_scope": list(ns.out_of_scope),
        "technology": list(getattr(ns, "technology", []) or []),
        "vendor": list(getattr(ns, "vendor", []) or []),
        "incident": list(getattr(ns, "incident", []) or []),
        "campaign": list(getattr(ns, "campaign", []) or []),
        "output_format": list(getattr(ns, "output_format", []) or []),
        "distribution": list(getattr(ns, "distribution", []) or []),
        "deadline": getattr(ns, "deadline", "") or "",
        "priority_justification": getattr(ns, "priority_justification", "") or "",
        "sub_questions": list(getattr(ns, "sub_questions", []) or []),
        "next_review": ns.next_review.isoformat() if ns.next_review else "",
        "intel_level": ns.intel_level,
        "mitre_attack_techniques": list(getattr(ns, "mitre_attack_techniques", []) or []),
    }


def pir_to_data(pir) -> dict:
    """Return a full PIR payload dict suitable for update_pir()."""
    return _pir_data_from_ns(pir)


def gir_to_data(gir) -> dict:
    """Return a full GIR payload dict suitable for update_gir()."""
    return _gir_data_from_ns(gir)


def _rewrite_parent_scope(misp, event, relation, new_values):
    """Rewrite the scope list ``relation`` on the parent PIR/GIR object
    of ``event`` to ``new_values``. Re-fetches afterwards so callers can
    keep working with a consistent view."""
    pir_obj = _get_obj(event, "zsazsa-pir")
    gir_obj = _get_obj(event, "zsazsa-gir")
    field = relation.replace("-", "_")
    if pir_obj:
        data = _pir_data_from_ns(_pir_ns(event))
        data["creator"] = _obj_attr(pir_obj, "creator") or ""
        data[field] = list(new_values)
        _sync_object_attributes(misp, event, "zsazsa-pir", _pir_obj(data), "PIR scope")
    elif gir_obj:
        data = _gir_data_from_ns(_gir_ns(event))
        data["creator"] = _obj_attr(gir_obj, "creator") or ""
        data[field] = list(new_values)
        _sync_object_attributes(misp, event, "zsazsa-gir", _gir_obj(data), "GIR scope")


def remove_focus_point_with_scope(req_uuid, attr_uuid):
    """Delete a focus point attribute and also drop its value from the
    matching scope list on the parent PIR/GIR object."""
    misp = _misp()
    event = misp.get_event(req_uuid, pythonify=True)
    if isinstance(event, dict) or event is None:
        raise ValueError(f"Requirement {req_uuid} not found")
    if not (_is_record(event, "zsazsa-pir", config.TAG_PIR) or _is_record(event, "zsazsa-gir", config.TAG_GIR)):
        raise ValueError(f"Event {req_uuid} is not a PIR or GIR")

    # Only one of this requirement's own scope items, never any other attribute.
    fp_attr = next((a for a in _get_fp_attrs(event) if a.uuid == attr_uuid), None)
    if fp_attr is None:
        return

    category, value, _ = (fp_attr.value.split("|", 2) + ["", "", ""])[:3]
    relation = _FP_CATEGORY_TO_RELATION.get(category)

    if relation:
        field = relation.replace("-", "_")
        pir_obj = _get_obj(event, "zsazsa-pir")
        gir_obj = _get_obj(event, "zsazsa-gir")
        if pir_obj or gir_obj:
            current = (_pir_ns(event) if pir_obj else _gir_ns(event))
            new_values = [v for v in getattr(current, field) if v != value]
            _rewrite_parent_scope(misp, event, relation, new_values)

    _delete_attribute(misp, attr_uuid, "delete focus point")


def sync_focus_points_category(req_uuid, category, values):
    """Replace all focus points of ``category`` for the PIR/GIR with
    ``values`` (deduplicated, trimmed) and align the parent scope list.
    Use for galaxy-backed categories where the user picks from a
    multi-select."""
    misp = _misp()
    event = misp.get_event(req_uuid, pythonify=True)
    if isinstance(event, dict) or event is None:
        return

    cleaned = []
    seen = set()
    for v in values:
        v = (v or "").strip()
        key = v.lower()
        if not v or key in seen:
            continue
        seen.add(key)
        cleaned.append(v)

    for a in _get_fp_attrs(event):
        if _fp_ns(a).category == category:
            _delete_attribute(misp, a.uuid, "delete focus point")

    for v in cleaned:
        add_focus_point(req_uuid, category, v)

    relation = _FP_CATEGORY_TO_RELATION.get(category)
    if relation:
        # Re-fetch so the scope rewrite runs against the updated event.
        event = misp.get_event(req_uuid, pythonify=True)
        if not isinstance(event, dict):
            _rewrite_parent_scope(misp, event, relation, cleaned)


def add_focus_point_with_scope(req_uuid, category, value):
    """Add a single focus point and append its value to the matching
    parent scope list (if applicable)."""
    add_focus_point(req_uuid, category, value)
    relation = _FP_CATEGORY_TO_RELATION.get(category)
    if not relation:
        return
    misp = _misp()
    event = misp.get_event(req_uuid, pythonify=True)
    if isinstance(event, dict) or event is None:
        return
    pir_obj = _get_obj(event, "zsazsa-pir")
    gir_obj = _get_obj(event, "zsazsa-gir")
    if not (pir_obj or gir_obj):
        return
    current = _pir_ns(event) if pir_obj else _gir_ns(event)
    field = relation.replace("-", "_")
    existing = list(getattr(current, field))
    if value not in existing:
        existing.append(value)
        _rewrite_parent_scope(misp, event, relation, existing)


# ── RFI CRUD ──────────────────────────────────────────────────────────────────

# SLA targets in business days, indexed by priority
RFI_SLA_DAYS = {"High": 2, "Medium": 5, "Low": 10}


def _build_output_format_list(obj):
    """Read output-format-list, falling back to legacy single-format fields."""
    raw = _obj_attr(obj, "output-format-list")
    if raw:
        lst = _json_list(raw)
        return [x for x in lst if isinstance(x, dict) and x.get("format")]
    old_fmt = _obj_attr(obj, "output-format") or ""
    old_tlp = _obj_attr(obj, "deliverable-tlp") or "amber"
    return [{"format": old_fmt, "tlp": old_tlp}] if old_fmt else []


def _rfi_obj(data):
    obj = _build_obj("zsazsa-rfi")
    _oa(obj, "rfi-id", data.get("rfi_id"))
    _oa(obj, "question", data.get("question"))
    _oa(obj, "context", data.get("context"))
    _oa(obj, "requester-name", data.get("requester_name"))
    _oa(obj, "requester-team", data.get("requester_team"))
    _oa(obj, "owner-uuid", data.get("owner_uuid"))
    _oa(obj, "owner-name", data.get("owner_name"))
    _oa(obj, "priority", data.get("priority", "Medium"))
    _oa(obj, "status", data.get("status", "New"))
    _oa(obj, "assigned-analyst", data.get("assigned_analyst"))
    _oa(obj, "due-date", data.get("due_date"))
    _oa(obj, "linked-pir-uuid", data.get("linked_pir_uuid"))
    _oa(obj, "linked-gir-uuid", data.get("linked_gir_uuid"))
    _oa_json(obj, "output-format-list", data.get("output_format_list", []))
    _oa(obj, "response", data.get("response"))
    _oa(obj, "response-confidence", data.get("response_confidence"))
    _oa(obj, "feedback-requirement-met", data.get("feedback_requirement_met"))
    _oa(obj, "feedback-on-time", data.get("feedback_on_time"))
    _oa(obj, "feedback-usefulness", data.get("feedback_usefulness"))
    _oa(obj, "feedback-suggestions", data.get("feedback_suggestions"))
    _oa(obj, "creator", data.get("creator"))
    _oa(obj, "triaged-by", data.get("triaged_by"))
    _oa(obj, "triaged-at", data.get("triaged_at"))
    _oa_json(obj, "triage-checklist", data.get("triage_checklist", []))
    _oa(obj, "rejection-reason", data.get("rejection_reason"))
    return obj


def _rfi_ns(event):
    uuid = event.uuid
    obj = _get_obj(event, "zsazsa-rfi")
    owner_uuid = _obj_attr(obj, "owner-uuid") or ""
    owner_name = _obj_attr(obj, "owner-name") or ""
    event_date = event.date
    fmt_list = _build_output_format_list(obj)
    attachments = [
        SimpleNamespace(uuid=a.uuid, id=a.uuid, filename=a.value)
        for a in (getattr(event, "attributes", []) or [])
        if getattr(a, "comment", "") == "zsazsa:rfi-attachment"
    ]
    notes = [
        SimpleNamespace(
            id=er.id,
            uuid=getattr(er, "uuid", str(er.id)),
            title=(getattr(er, "name", "") or "")[6:],
            content=getattr(er, "content", "") or "",
            date=report_date(er),
        )
        for er in (getattr(event, "event_reports", []) or [])
        if (getattr(er, "name", "") or "").startswith("note: ")
    ]
    return SimpleNamespace(
        id=uuid,
        uuid=uuid,
        misp_url=f"{config.MISP_WEBAPP_URL}/events/view/{uuid}",
        history_url=f"{config.MISP_WEBAPP_URL}/audit_logs/eventIndex/{uuid}",
        rfi_id=_obj_attr(obj, "rfi-id") or "",
        question=_obj_attr(obj, "question") or "",
        context=_obj_attr(obj, "context") or "",
        requester_name=_obj_attr(obj, "requester-name") or "",
        requester_team=_obj_attr(obj, "requester-team") or "",
        owner_uuid=owner_uuid,
        owner_name=owner_name,
        priority=_obj_attr(obj, "priority") or "Medium",
        status=_obj_attr(obj, "status") or "New",
        assigned_analyst=_obj_attr(obj, "assigned-analyst") or "",
        due_date=_parse_date(_obj_attr(obj, "due-date")),
        linked_pir_uuid=_obj_attr(obj, "linked-pir-uuid") or "",
        linked_gir_uuid=_obj_attr(obj, "linked-gir-uuid") or "",
        output_format_list=fmt_list,
        # The response goes out under the strictest TLP of its formats.
        deliverable_tlp=strictest_tlp([f["tlp"] for f in fmt_list]) if fmt_list else "amber",
        response=_obj_attr(obj, "response") or "",
        response_confidence=_obj_attr(obj, "response-confidence") or "",
        feedback_requirement_met=_obj_attr(obj, "feedback-requirement-met") or "",
        feedback_on_time=_obj_attr(obj, "feedback-on-time") or "",
        feedback_usefulness=_obj_attr(obj, "feedback-usefulness") or "",
        feedback_suggestions=_obj_attr(obj, "feedback-suggestions") or "",
        creator=_obj_attr(obj, "creator") or "",
        triaged_by=_obj_attr(obj, "triaged-by") or "",
        triaged_at=_obj_attr(obj, "triaged-at") or "",
        triage_checklist=_json_list(_obj_attr(obj, "triage-checklist")),
        rejection_reason=_obj_attr(obj, "rejection-reason") or "",
        # A New RFI has not been triaged; any other status means it has.
        triaged=(_obj_attr(obj, "status") or "New") != "New",
        created_at=_parse_dt(event_date.isoformat() if event_date else None),
        attachments=attachments,
        notes=notes,
    )


def next_rfi_id():
    return _next_id(config.TAG_RFI, "RFI")


# The statuses of an RFI still waiting for its answer.
RFI_OPEN_STATUSES = ("New", "Acknowledged", "In Progress")


def list_rfis(strict=False):
    result = [_rfi_ns(e) for e in _tagged_events(config.TAG_RFI, strict)]
    result.sort(key=lambda r: r.rfi_id, reverse=True)
    return result


def get_rfi(uuid):
    event = _zsazsa_event(uuid, "zsazsa-rfi", config.TAG_RFI)
    return None if event is None else _rfi_ns(event)


def create_rfi(data):
    data["creator"] = misp_session.current_user_email()
    misp = _misp()
    data["rfi_id"] = _reserve_sequence_id(misp, config.TAG_RFI, "RFI", data.get("rfi_id"))
    info = f"[zsazsa:rfi] {data['rfi_id']}: {data.get('question', '')[:80]}"
    event = _make_event(info)
    return _add_record(misp, event, config.TAG_RFI, _rfi_obj(data), "RFI")


def update_rfi(uuid, data):
    """Save ``data`` over an existing RFI, which is not created again when it
    has gone, as for a PIR."""
    event = _zsazsa_event(uuid, "zsazsa-rfi", config.TAG_RFI)
    if event is None:
        raise ValueError(f"RFI {uuid} not found")
    misp = _misp()
    old = _get_obj(event, "zsazsa-rfi")
    if old:
        data["creator"] = _obj_attr(old, "creator") or ""
        # The id is the RFI's identity: dropping it here would delete the
        # attribute and rewrite the event title without it.
        data.setdefault("rfi_id", _obj_attr(old, "rfi-id") or "")
        # Triage fields are set only through update_rfi_triage; a plain content
        # edit or a Kanban move must not wipe them, so carry them over unless the
        # caller supplied a value.
        for key, rel in (("triaged_by", "triaged-by"), ("triaged_at", "triaged-at"),
                         ("rejection_reason", "rejection-reason")):
            data.setdefault(key, _obj_attr(old, rel) or "")
        data.setdefault("triage_checklist", _json_list(_obj_attr(old, "triage-checklist")))
    _sync_object_attributes(misp, event, "zsazsa-rfi", _rfi_obj(data), "RFI")
    rfi_id = data.get("rfi_id", "")
    info = f"[zsazsa:rfi] {rfi_id}: {data.get('question', '')[:80]}"
    _check(misp.update_event({"Event": {"id": event.id, "info": info}}), "rename the RFI")


def delete_rfi(uuid):
    _delete_record(uuid, "zsazsa-rfi", config.TAG_RFI, "RFI")


def add_rfi_attachment(event_uuid, filename, file_bytes):
    import base64
    misp = _misp()
    attr = MISPAttribute()
    attr.type = "attachment"
    attr.category = "External analysis"
    attr.value = filename
    attr.data = base64.b64encode(file_bytes).decode("utf-8")
    attr.comment = "zsazsa:rfi-attachment"
    attr.to_ids = False
    result = _check(misp.add_attribute(event_uuid, attr, pythonify=True), "add RFI attachment")
    return result.uuid


def delete_rfi_attachment(attr_uuid):
    misp = _misp()
    _delete_attribute(misp, attr_uuid, "delete RFI attachment")


def fetch_attachment(attr_uuid):
    """Return one attachment attribute with the file itself attached.

    with_attachments is what makes MISP send the bytes along; a plain attribute
    fetch describes the attachment without its content.
    """
    misp = _misp()
    found = misp.search(controller="attributes", uuid=attr_uuid,
                        with_attachments=True, pythonify=True)
    if isinstance(found, dict) or not found:
        raise RuntimeError(f"Attachment {attr_uuid} not found")
    attr = found[0]
    if attr.data is None:
        raise RuntimeError(f"Attachment {attr_uuid} has no file")
    return attr


def get_rfi_attachment_content(attr_uuid):
    attr = fetch_attachment(attr_uuid)
    return attr.data.getvalue(), attr.value


def add_rfi_note(event_uuid, title, content):
    from pymisp import MISPEventReport
    misp = _misp()
    er = MISPEventReport()
    er.name = f"note: {title}"
    er.content = content
    result = _check(misp.add_event_report(event_uuid, er), "add RFI note")
    if isinstance(result, dict):
        return result.get("EventReport", {}).get("id")
    return getattr(result, "id", None)


def delete_rfi_note(report_id):
    # Hard delete: a soft-deleted event report is still returned by get_event,
    # so the note would keep appearing after deletion.
    misp = _misp()
    _check(misp.delete_event_report(report_id, hard=True), "delete RFI note")


# ── Indicator feeds (saved MISP indicator searches) ──────────────────────────

def _indicator_feed_obj(data):
    obj = _build_obj("zsazsa-indicator-feed")
    _oa(obj, "feed-id", data.get("feed_id"))
    _oa(obj, "name", data.get("name"))
    _oa(obj, "description", data.get("description"))
    _oa(obj, "query", json.dumps(data.get("query") or {}))
    _oa(obj, "tlp", data.get("tlp", "clear"))
    _oa(obj, "audience", data.get("audience"))
    _oa(obj, "author", data.get("author"))
    _oa(obj, "feedback-by", data.get("feedback_by"))
    # Your organisation only, whatever the event has: the token is the whole
    # credential for the public URL, and an event shared wider syncs it.
    _oa(obj, "token", data.get("token"), distribution=0)
    _oa(obj, "public-url", "enabled" if data.get("public_url_enabled", True) else "disabled")
    _oa(obj, "creator", data.get("creator"))
    _oa(obj, "linked-pir-uuid", data.get("linked_pir_uuid"))
    _oa(obj, "cache-interval", data.get("cache_interval"))
    _oa(obj, "cache-anchor", data.get("cache_anchor"))
    return obj


def _public_url_enabled(obj):
    # Feeds saved before the setting existed keep the URL they had.
    return (_obj_attr(obj, "public-url") or "enabled") == "enabled"


def _indicator_feed_ns(event):
    uuid = event.uuid
    obj = _get_obj(event, "zsazsa-indicator-feed")
    event_date = event.date
    return SimpleNamespace(
        id=uuid,
        uuid=uuid,
        misp_url=f"{config.MISP_WEBAPP_URL}/events/view/{uuid}",
        history_url=f"{config.MISP_WEBAPP_URL}/audit_logs/eventIndex/{uuid}",
        feed_id=_obj_attr(obj, "feed-id") or "",
        name=_obj_attr(obj, "name") or "",
        description=_obj_attr(obj, "description") or "",
        query=_json_dict(_obj_attr(obj, "query")),
        tlp=_obj_attr(obj, "tlp") or "clear",
        audience=", ".join(_audience_roles(_obj_attr(obj, "audience"))),
        author=_obj_attr(obj, "author") or "",
        feedback_by=_parse_date(_obj_attr(obj, "feedback-by")),
        token=_obj_attr(obj, "token") or "",
        public_url_enabled=_public_url_enabled(obj),
        creator=_obj_attr(obj, "creator") or "",
        linked_pir_uuid=_obj_attr(obj, "linked-pir-uuid") or "",
        cache_interval=_obj_attr(obj, "cache-interval") or "",
        cache_anchor=_obj_attr(obj, "cache-anchor") or "",
        created_at=_parse_dt(event_date.isoformat() if event_date else None),
    )


def list_indicator_feeds(strict=False):
    result = [_indicator_feed_ns(e) for e in _tagged_events(config.TAG_INDICATOR_FEED, strict)]
    result.sort(key=lambda f: f.name.lower())
    return result


def get_indicator_feed(uuid):
    event = _zsazsa_event(uuid, "zsazsa-indicator-feed", config.TAG_INDICATOR_FEED)
    return None if event is None else _indicator_feed_ns(event)


def create_indicator_feed(data):
    data["creator"] = misp_session.current_user_email()
    data.setdefault("tlp", "clear")
    # Unguessable capability token for the public export URL.
    data["token"] = data.get("token") or secrets.token_urlsafe(16)
    misp = _misp()
    data["feed_id"] = _reserve_sequence_id(misp, config.TAG_INDICATOR_FEED, "FEED", data.get("feed_id"))
    info = f"[zsazsa:indicator-feed] {data['feed_id']}: {(data.get('name') or '')[:80]}"
    event = _make_event(info, extra_tags=[f"tlp:{data['tlp']}"])
    return _add_record(misp, event, config.TAG_INDICATOR_FEED, _indicator_feed_obj(data), "indicator feed")


def update_indicator_feed(uuid, data):
    """Save ``data`` over a feed. One that has gone, or that MISP could not
    read, is not made again: that would be a second feed with a new token."""
    event = _zsazsa_event(uuid, "zsazsa-indicator-feed", config.TAG_INDICATOR_FEED)
    if event is None:
        raise ValueError(f"Event {uuid} is not an indicator feed")
    misp = _misp()
    old = _get_obj(event, "zsazsa-indicator-feed")
    if old:
        data.setdefault("creator", _obj_attr(old, "creator") or "")
        # Keep the capability token stable across edits so saved URLs keep working.
        data.setdefault("token", _obj_attr(old, "token") or secrets.token_urlsafe(16))
        data.setdefault("public_url_enabled", _public_url_enabled(old))
    obj = _indicator_feed_obj(data)
    _sync_object_attributes(misp, event, "zsazsa-indicator-feed", obj, "indicator feed")
    info = f"[zsazsa:indicator-feed] {data.get('feed_id', '')}: {(data.get('name') or '')[:80]}"
    _check(misp.update_event({"Event": {"id": event.id, "info": info}}), "rename the indicator feed")
    _sync_tlp_tag(misp, event, _obj_attr(obj, "tlp"))
    return event.uuid


def new_indicator_feed_token(uuid):
    """Give a feed a new public-URL token and return it. The old link answers
    like an unknown one from then on; everything else about the feed stays."""
    feed = get_indicator_feed(uuid)
    if feed is None:
        raise ValueError(f"Event {uuid} is not an indicator feed")
    token = secrets.token_urlsafe(16)
    update_indicator_feed(uuid, {**vars(feed), "token": token})
    return token


def profiles_using_indicator_feed(feed_uuid: str) -> list:
    """Threat actor profiles that embed this feed. A profile stores the uuid, so
    deleting the feed leaves it pointing at nothing."""
    return [t for t in list_threat_actor_profiles() if feed_uuid in (t.indicator_feeds or [])]


def delete_indicator_feed(uuid):
    _delete_record(uuid, "zsazsa-indicator-feed", config.TAG_INDICATOR_FEED, "indicator feed")


def get_indicator_feed_by_token(token):
    """The feed whose public URL holds this token, or None. A feed with its
    public URL switched off is not found."""
    token = (token or "").strip()
    if not token:
        return None
    return next((f for f in list_indicator_feeds() if f.token == token and f.public_url_enabled), None)


# ── Threat actor profiles (saved MISP-backed actor write-ups) ────────────────

def galaxy_enrichment(actors) -> dict:
    """Merge threat-actor galaxy context for one or more actors.

    Returns capabilities/mode_of_operation/synonyms as joined strings and refs as
    a list, for the interactive "complete profile" button. geographic_scope and
    sectors come back as galaxy items to tick, from the actor's recorded victims
    and target categories. victimology is returned as (actor, text) pairs since it
    is recorded as a note rather than a field.
    """
    caps, modes, syns, refs, victimology = [], [], [], [], []
    origin, motivation, sponsorship = [], [], []
    victims, categories = [], []
    seen_syn = set()
    for actor in actors:
        meta = threat_actor_galaxy_meta(actor)
        if not meta:
            continue
        caps += [c for c in meta["capabilities"] if c]
        modes += [m for m in meta["mode_of_operation"] if m]
        for s in meta["synonyms"]:
            if s and s.strip().lower() not in seen_syn:
                syns.append(s.strip())
                seen_syn.add(s.strip().lower())
        for r in meta["refs"]:
            if r and r not in refs:
                refs.append(r)
        origin += [o for o in meta["suspected_origin"] if o]
        motivation += [m for m in meta["motivation"] if m]
        sponsorship += [s for s in meta["sponsorship"] if s]
        victims += [v for v in meta["victims"] if v]
        categories += [c for c in meta["target_categories"] if c]
        vic = "\n".join(meta["victimology"]).strip()
        if vic:
            victimology.append((actor, vic))
    # De-duplicate the single-line fields while keeping order.
    def _uniq_join(items, sep=", "):
        out = []
        for i in items:
            if i not in out:
                out.append(i)
        return sep.join(out)
    return {
        "capabilities": "\n".join(caps),
        "mode_of_operation": "\n".join(modes),
        "synonyms": ", ".join(syns),
        # The scope fields take galaxy values, so these come back as the items to
        # tick rather than as text to append.
        "geographic_scope": _match_scope_items(victims, galaxy_geography()),
        "sectors": _match_scope_items(categories, galaxy_sectors()),
        "refs": refs,
        "suspected_origin": _uniq_join(origin),
        "motivation": _uniq_join(motivation),
        "sponsorship": _uniq_join(sponsorship),
        "victimology": victimology,
    }


def _add_victimology_notes(uuid, victimology):
    for actor, text in victimology:
        add_rfi_note(uuid, f"Victimology: {actor} (from MISP galaxy)", text)


def _tap_obj(data):
    obj = _build_obj("zsazsa-threat-actor-profile")
    _oa(obj, "tap-id", data.get("tap_id"))
    _oa(obj, "title", data.get("title"))
    _oa(obj, "summary", data.get("summary"))
    _oa_json(obj, "threat-actors", data.get("threat_actors", []))
    _oa(obj, "audience", data.get("audience"))
    _oa(obj, "tlp", data.get("tlp", "amber"))
    _oa(obj, "status", data.get("status", "Draft"))
    _oa(obj, "published-at", data.get("published_at"))
    _oa(obj, "linked-pir-uuid", data.get("linked_pir_uuid"))
    _oa(obj, "source-reliability", data.get("source_reliability"))
    _oa(obj, "source-credibility", data.get("source_credibility"))
    _oa(obj, "attribution-rationale", data.get("attribution_rationale"))
    _oa(obj, "assessment-confidence", data.get("assessment_confidence"))
    _oa(obj, "review-date", data.get("review_date"))
    _oa_json(obj, "actor-types", data.get("actor_types", []))
    _oa(obj, "synonyms", data.get("synonyms"))
    _oa(obj, "suspected-origin", data.get("suspected_origin"))
    _oa(obj, "origin-confidence", data.get("origin_confidence"))
    _oa(obj, "motivation", data.get("motivation"))
    _oa(obj, "sponsorship", data.get("sponsorship"))
    _oa(obj, "capabilities", data.get("capabilities"))
    _oa(obj, "mode-of-operation", data.get("mode_of_operation"))
    _oa(obj, "infrastructure", data.get("infrastructure"))
    _oa(obj, "rec-prevention", data.get("rec_prevention"))
    _oa(obj, "rec-detection", data.get("rec_detection"))
    _oa(obj, "rec-response", data.get("rec_response"))
    _oa_json(obj, "indicator-feeds", data.get("indicator_feeds", []))
    _oa_json(obj, "geographic-scope", data.get("geographic_scope", []))
    _oa_json(obj, "sectors", data.get("sectors", []))
    _oa_json(obj, "mitre-attack-techniques", data.get("mitre_attack_techniques", []))
    _oa_json(obj, "threat-types", data.get("threat_types", []))
    _oa(obj, "time-frame", data.get("time_frame"))
    _oa_json(obj, "technology", data.get("technology", []))
    _oa_json(obj, "vendor", data.get("vendor", []))
    _oa(obj, "external-references", _join_lines(data.get("external_references")))
    _oa(obj, "feedback-deadline", data.get("feedback_deadline"))
    _oa(obj, "author", data.get("author"))
    _oa(obj, "creator", data.get("creator"))
    return obj


def _tap_ns(event):
    uuid = event.uuid
    obj = _get_obj(event, "zsazsa-threat-actor-profile")
    notes = [
        SimpleNamespace(
            id=er.id,
            uuid=getattr(er, "uuid", str(er.id)),
            title=(getattr(er, "name", "") or "")[6:],
            content=getattr(er, "content", "") or "",
            date=report_date(er),
        )
        for er in (getattr(event, "event_reports", []) or [])
        if (getattr(er, "name", "") or "").startswith("note: ")
    ]
    return SimpleNamespace(
        id=uuid,
        uuid=uuid,
        misp_url=f"{config.MISP_WEBAPP_URL}/events/view/{uuid}",
        history_url=f"{config.MISP_WEBAPP_URL}/audit_logs/eventIndex/{uuid}",
        tap_id=_obj_attr(obj, "tap-id") or "",
        title=_obj_attr(obj, "title") or "",
        summary=_obj_attr(obj, "summary") or "",
        threat_actors=_json_list(_obj_attr(obj, "threat-actors")),
        audience=", ".join(_audience_roles(_obj_attr(obj, "audience"))),
        tlp=_obj_attr(obj, "tlp") or "amber",
        status=_obj_attr(obj, "status") or "Draft",
        published_at=_parse_dt(_obj_attr(obj, "published-at")),
        published=bool(getattr(event, "published", False)),
        linked_pir_uuid=_obj_attr(obj, "linked-pir-uuid") or "",
        source_reliability=_obj_attr(obj, "source-reliability") or "",
        source_credibility=_obj_attr(obj, "source-credibility") or "",
        attribution_rationale=_obj_attr(obj, "attribution-rationale") or "",
        assessment_confidence=_obj_attr(obj, "assessment-confidence") or "",
        review_date=_parse_date(_obj_attr(obj, "review-date")),
        actor_types=_json_list(_obj_attr(obj, "actor-types")),
        synonyms=_obj_attr(obj, "synonyms") or "",
        suspected_origin=_obj_attr(obj, "suspected-origin") or "",
        origin_confidence=_obj_attr(obj, "origin-confidence") or "",
        motivation=_obj_attr(obj, "motivation") or "",
        sponsorship=_obj_attr(obj, "sponsorship") or "",
        capabilities=_obj_attr(obj, "capabilities") or "",
        mode_of_operation=_obj_attr(obj, "mode-of-operation") or "",
        infrastructure=_obj_attr(obj, "infrastructure") or "",
        rec_prevention=_obj_attr(obj, "rec-prevention") or "",
        rec_detection=_obj_attr(obj, "rec-detection") or "",
        rec_response=_obj_attr(obj, "rec-response") or "",
        indicator_feeds=_json_list(_obj_attr(obj, "indicator-feeds")),
        geographic_scope=_json_list(_obj_attr(obj, "geographic-scope")),
        sectors=_json_list(_obj_attr(obj, "sectors")),
        mitre_attack_techniques=_json_list(_obj_attr(obj, "mitre-attack-techniques")),
        threat_types=_json_list(_obj_attr(obj, "threat-types")),
        time_frame=_obj_attr(obj, "time-frame") or "",
        technology=_json_list(_obj_attr(obj, "technology")),
        vendor=_json_list(_obj_attr(obj, "vendor")),
        external_references=(_obj_attr(obj, "external-references") or "").splitlines(),
        feedback_deadline=_parse_date(_obj_attr(obj, "feedback-deadline")),
        author=_obj_attr(obj, "author") or "",
        creator=_obj_attr(obj, "creator") or "",
        notes=notes,
        created_at=_parse_dt(event.date.isoformat() if event.date else None),
    )


def list_threat_actor_profiles(status=None, strict=False):
    result = [_tap_ns(e) for e in _tagged_events(config.TAG_THREAT_ACTOR_PROFILE, strict)]
    if status:
        result = [t for t in result if t.status == status]
    result.sort(key=lambda t: t.tap_id)
    return result


def get_threat_actor_profile(uuid):
    event = _zsazsa_event(uuid, "zsazsa-threat-actor-profile", config.TAG_THREAT_ACTOR_PROFILE)
    return None if event is None else _tap_ns(event)


def create_threat_actor_profile(data):
    data["creator"] = misp_session.current_user_email()
    data.setdefault("status", "Draft")
    data.setdefault("tlp", "amber")
    # Text fields are filled interactively via the "complete profile" button;
    # only victimology is recorded server-side (it becomes a note).
    victimology = galaxy_enrichment(data.get("threat_actors") or [])["victimology"]
    misp = _misp()
    data["tap_id"] = _reserve_sequence_id(misp, config.TAG_THREAT_ACTOR_PROFILE, "TAP", data.get("tap_id"))
    info = f"[zsazsa:threat-actor-profile] {data['tap_id']}: {(data.get('title') or '')[:80]}"
    event = _make_event(info, extra_tags=[f"tlp:{data['tlp']}"])
    uuid = _add_record(misp, event, config.TAG_THREAT_ACTOR_PROFILE, _tap_obj(data), "threat actor profile")
    # Add the selected threat actors (and other scope) as local galaxy tags.
    _apply_scope_tags(misp, uuid, data, local=True)
    _add_victimology_notes(uuid, victimology)
    return uuid


class ProductChanged(RuntimeError):
    """Someone saved a product after the form that is saved now was opened."""


def _form_digest(values) -> str:
    """What an edit form was made from, short enough for a hidden field."""
    return hashlib.sha256(json.dumps(values, sort_keys=True, default=str).encode()).hexdigest()


def digest_to_retry(opened, half_saved, product, read, digest):
    """The digest for a form whose save failed, and whether MISP may hold a part
    of that save that could not be read. That part is not someone else's change,
    so with the digest of it the form can be saved again. A form that was out of
    date already, as ``product`` was read before, stays so, and ``half_saved``."""
    if digest(product) != opened:
        return opened, half_saved
    try:
        now = read(product.uuid)
    except Exception:
        logger.warning("Could not read %s again after a failed save", product.uuid, exc_info=True)
        now = None
    return (digest(now), False) if now else (opened, True)


# A profile is read and written back in several MISP calls, as a briefing is.
_tap_write_lock = threading.RLock()


def threat_actor_profile_digest(tap) -> str:
    return _form_digest([getattr(tap, field, None) for field in _TAP_FIELDS])


def update_threat_actor_profile(uuid, data, opened=None):
    """Save ``data`` over a profile. One that has gone, or that MISP could not
    read, is not made again: that would be a second profile with the same id.

    ``opened`` is the threat_actor_profile_digest of the profile ``data`` was
    based on. When it is given and the stored profile has another, nothing is
    written and ProductChanged is raised."""
    with _tap_write_lock:
        return _update_threat_actor_profile(uuid, data, opened)


def change_threat_actor_profile(uuid, changes, hidden=None):
    """Change the fields in ``changes`` and keep what the others have stored now,
    as change_der does for a request. False when there is no such profile, or
    ``hidden`` says that the caller may not see it. A published one raises ValueError."""
    with _tap_write_lock:
        tap = get_threat_actor_profile(uuid)
        if tap is None or (hidden and hidden(tap)):
            return False
        if tap.status == "Published":
            raise ValueError(f"{tap.tap_id} is published, and a published profile cannot be changed or deleted.")
        update_threat_actor_profile(uuid, {**{field: getattr(tap, field) for field in _TAP_FIELDS}, **changes})
        return True


def _update_threat_actor_profile(uuid, data, opened):
    event = _zsazsa_event(uuid, "zsazsa-threat-actor-profile", config.TAG_THREAT_ACTOR_PROFILE)
    if event is None:
        raise ValueError(f"Event {uuid} is not a threat actor profile")
    if opened is not None and threat_actor_profile_digest(_tap_ns(event)) != opened:
        raise ProductChanged(f"Threat actor profile {uuid} was changed after it was opened")
    misp = _misp()
    uuid = event.uuid
    old = _get_obj(event, "zsazsa-threat-actor-profile")
    old_actors = _json_list(_obj_attr(old, "threat-actors")) if old else []
    if old:
        # Provenance and lifecycle are set elsewhere; carry them over on a plain edit.
        data.setdefault("creator", _obj_attr(old, "creator") or "")
        data.setdefault("status", _obj_attr(old, "status") or "Draft")
        data.setdefault("published_at", _obj_attr(old, "published-at") or "")
    # Enrich only from newly added actors so a manual edit is not overwritten on
    # every save and victimology notes are not duplicated.
    seen = {a.lower() for a in old_actors}
    new_actors = [a for a in (data.get("threat_actors") or []) if a.lower() not in seen]
    victimology = galaxy_enrichment(new_actors)["victimology"]
    obj = _tap_obj(data)
    _sync_object_attributes(misp, event, "zsazsa-threat-actor-profile", obj, "threat actor profile")
    info = f"[zsazsa:threat-actor-profile] {data.get('tap_id', '')}: {(data.get('title') or '')[:80]}"
    _apply_scope_tags(misp, uuid, data, new_info=info, _event=event, local=True)
    _sync_tlp_tag(misp, event, _obj_attr(obj, "tlp"))
    _add_victimology_notes(uuid, victimology)
    return uuid


# Everything a profile object holds apart from its lifecycle. Publishing
# rewrites the object, so it has to carry all of these across.
_TAP_FIELDS = (
    "tap_id", "title", "summary", "threat_actors", "audience", "tlp",
    "linked_pir_uuid", "source_reliability", "source_credibility",
    "attribution_rationale", "assessment_confidence", "review_date",
    "actor_types", "synonyms", "suspected_origin", "origin_confidence",
    "motivation", "sponsorship", "capabilities", "mode_of_operation",
    "infrastructure", "rec_prevention", "rec_detection", "rec_response",
    "indicator_feeds", "geographic_scope", "sectors", "mitre_attack_techniques",
    "threat_types", "time_frame", "technology", "vendor", "external_references",
    "feedback_deadline", "author", "creator",
)


def tap_field_errors(data):
    """What is wrong with the fields of a threat actor profile, one message
    each. The profile form and the API both check with this. The galaxy values
    are left out: one MISP does not know is kept and just not tagged."""
    errors = []
    if not data.get("title", "").strip():
        errors.append("Title is required.")
    roles = [role for role in data.get("audience", "").split(", ") if role]
    if not roles:
        errors.append("Select at least one audience.")
    not_roles = [role for role in roles if role not in STAKEHOLDER_ROLES]
    if not_roles:
        errors.append(f"Not a stakeholder role for the audience: {', '.join(not_roles)}.")
    if data.get("tlp", "amber") not in TLP_LEVELS:
        errors.append(f"The TLP has to be one of: {', '.join(TLP_LEVELS)}.")
    if data.get("source_reliability") and data["source_reliability"] not in FIA_RELIABILITIES:
        errors.append(f"The source reliability has to be one of: {', '.join(FIA_RELIABILITIES)}, or none.")
    if data.get("source_credibility") and data["source_credibility"] not in FIA_CREDIBILITIES:
        errors.append(f"The source credibility has to be one of: {', '.join(FIA_CREDIBILITIES)}, or none.")
    confidences = [value for value, _label, _meaning in ESTIMATIVE_CONFIDENCE]
    for field, label in (("assessment_confidence", "assessment"), ("origin_confidence", "origin")):
        if data.get(field) and data[field] not in confidences:
            errors.append(f"The {label} confidence has to be one of: {', '.join(confidences)}, or none.")
    types = {actor_type["name"] for actor_type in getattr(config, "THREAT_ACTOR_TYPES", [])}
    not_types = [actor_type for actor_type in data.get("actor_types", []) if actor_type not in types]
    if not_types:
        errors.append(f"Not a threat actor type: {', '.join(not_types)}.")
    return errors


def publish_threat_actor_profile(uuid):
    with _tap_write_lock:
        return _publish_threat_actor_profile(uuid)


def _publish_threat_actor_profile(uuid):
    tap = get_threat_actor_profile(uuid)
    if tap is None:
        raise RuntimeError("threat actor profile not found")
    data = {field: getattr(tap, field) for field in _TAP_FIELDS}
    data["status"] = "Published"
    data["published_at"] = date.today().isoformat()
    update_threat_actor_profile(uuid, data)
    return publish_event(_misp(), uuid, f"threat actor profile {tap.tap_id}")


def delete_threat_actor_profile(uuid):
    with _tap_write_lock:
        _delete_record(uuid, "zsazsa-threat-actor-profile", config.TAG_THREAT_ACTOR_PROFILE, "threat actor profile")


# ── Indicator-feed MISP servers (the data-collection sources) ────────────────

# zsazsa's own MISP is one of the servers a feed can query, on unless an analyst
# says otherwise, and first: a value on several servers is reported by the first.
WEBAPP_STORE_ID = "zsazsa-store"


def _server_id(s):
    """A server's id, falling back to its label and then its URL."""
    return s.get("id") or s.get("label") or s.get("url")


def _server_usable(s):
    """Whether a configured server can actually be queried."""
    return bool(s.get("url") and s.get("api_key"))


def _webapp_store_server():
    """The webapp's own MISP as a server entry, or None when it has no keys."""
    url = (getattr(config, "MISP_WEBAPP_URL", "") or "").strip()
    key = (getattr(config, "MISP_WEBAPP_KEY", "") or "").strip()
    if not (url and key):
        return None
    return {
        "id": WEBAPP_STORE_ID,
        "label": "MISP webapp store",
        "url": url,
        "api_key": key,
        "verify_tls": getattr(config, "MISP_WEBAPP_VERIFYCERT", True),
        "enabled": True,
        "store": True,
    }


def _feed_server_configs():
    """Every MISP a feed can query, in the order their results take precedence:
    zsazsa's own store first, then the collection sources. A source that has
    taken the store's id keeps it, so one id never names two servers."""
    store = _webapp_store_server()
    servers = list(getattr(config, "MISP_SERVERS", []) or [])
    if store and not any(_server_id(s) == WEBAPP_STORE_ID for s in servers):
        return [store] + servers
    return servers


def _feed_client(s):
    """A PyMISP client for one server, cached per request the way _misp() is.

    Building one costs a round trip. Keyed on the connection rather than on the
    server id, so two servers written with the same id still get one each.
    """
    key = (s["url"], s["api_key"])
    try:
        from flask import g
        if not hasattr(g, "_feed_clients"):
            g._feed_clients = {}
        cache = g._feed_clients
    except RuntimeError:
        cache = {}
    if key not in cache:
        cache[key] = PyMISP(s["url"], s["api_key"], s.get("verify_tls", True), timeout=HTTP_TIMEOUT)
    return cache[key]


def _distinct_servers(configs):
    """The usable server configs, each URL once: the scraper is often the store
    itself, and asking one server twice doubles what it answers."""
    servers, seen = [], set()
    for s in configs:
        url = (s.get("url") or "").rstrip("/")
        if _server_usable(s) and url not in seen:
            seen.add(url)
            servers.append(s)
    return servers


def _collection_servers():
    """The scraper and every enabled collection-source server, as server configs."""
    configs = []
    if scraper_enabled():
        configs.append({"id": "scraper", "label": "MISP scraper", "url": config.MISP_URL,
                        "api_key": config.MISP_KEY, "verify_tls": config.MISP_VERIFYCERT})
    return configs + [s for s in getattr(config, "MISP_SERVERS", []) or [] if s.get("enabled", True)]


def indicator_stat_servers():
    """The server configs the pipeline counts indicators on: zsazsa's own store,
    the scraper and every enabled collection-source server, each once. A server
    without an API key is left out."""
    return _distinct_servers([s for s in [_webapp_store_server()] if s] + _collection_servers())


def indicator_feed_servers():
    """Selectable MISP servers for the indicator feed, in precedence order.

    Returns dicts with id, label, url, enabled, store and usable (no secrets).
    A server without an API key is listed rather than hidden, marked unusable:
    it is configured, an analyst can see it is there, and silently leaving it out
    only reads as the setting not having worked.
    """
    servers = []
    for s in _feed_server_configs():
        servers.append({
            "id": _server_id(s),
            "label": s.get("label") or s.get("url"),
            "url": s.get("url"),
            "enabled": bool(s.get("enabled", True)),
            "store": bool(s.get("store")),
            "usable": _server_usable(s),
        })
    return servers


def _indicator_feed_clients(server_ids=None):
    """Build (id, label, url, client) for the selected servers, in precedence
    order.

    `server_ids` selects specific servers; when falsy, all enabled servers are
    used. Servers with no API key, and servers that cannot be reached, are
    skipped (logged).
    """
    wanted = set(server_ids or [])
    clients = []
    for s in _feed_server_configs():
        sid = _server_id(s)
        if not _server_usable(s):
            continue
        if wanted:
            if sid not in wanted:
                continue
        elif not s.get("enabled", True):
            continue
        try:
            client = _feed_client(s)
        except Exception as exc:
            logger.warning("Indicator feed: cannot connect to MISP server %r (%s): %s", sid, s.get("url"), exc)
            continue
        clients.append((sid, s.get("label") or s["url"], s["url"].rstrip("/"), client))
    return clients


# ── MISP metadata pulls for the indicator-feed query builder ──────────────────

def _union_over_servers(extract):
    """Apply `extract(client)` to every enabled indicator-feed server and union
    the resulting iterables into one sorted, de-duplicated list."""
    values = set()
    for _sid, _label, _url, client in _indicator_feed_clients():
        try:
            values.update(v for v in (extract(client) or []) if v)
        except Exception:
            logger.exception("Indicator feed metadata pull failed for a server")
    return sorted(values, key=str.lower)


def fetch_misp_organisations():
    """Organisation names across all enabled indicator-feed MISP servers."""
    def _orgs(client):
        orgs = client.organisations(scope="all", pythonify=True)
        return [] if not orgs or isinstance(orgs, dict) else [getattr(o, "name", "") for o in orgs]
    return _union_over_servers(_orgs)


_org_name_cache: dict = {}  # org uuid -> name, "" when no server knows it
_org_name_ts: float = 0.0
_ORG_NAME_TTL = 600  # seconds, as the galaxy lists use


def organisation_name(uuid: str) -> str:
    """The name of the MISP organisation with this UUID, "" for anything else.

    MISP takes a name or a UUID in a query, but a UUID says nothing about whose
    data a feed has. Looked up once per UUID, misses included, so a query
    holding one does not ask again on every keystroke.
    """
    global _org_name_ts
    uuid = _extract_uuid(uuid)
    if not uuid:
        return ""
    now = time.time()
    if now - _org_name_ts >= _ORG_NAME_TTL:
        _org_name_cache.clear()
        _org_name_ts = now
    if uuid in _org_name_cache:
        return _org_name_cache[uuid]
    name = ""
    for sid, _label, _url, client in _indicator_feed_clients(None):
        try:
            org = client.get_organisation(uuid, pythonify=True)
        except Exception as exc:
            logger.warning("Could not read organisation %s from %s: %s", uuid, sid, exc)
            continue
        name = getattr(org, "name", "") or ""
        if name:
            break
    _org_name_cache[uuid] = name
    return name


def fetch_misp_tags():
    """Tag names across all enabled indicator-feed MISP servers."""
    def _tags(client):
        tags = client.tags(pythonify=True)
        return [] if not tags or isinstance(tags, dict) else [getattr(t, "name", "") for t in tags]
    return _union_over_servers(_tags)


def local_attribute_types():
    """MISP attribute types from the PyMISP-bundled describeTypes.json (no network)."""
    import pymisp as _pymisp
    path = os.path.join(os.path.dirname(_pymisp.__file__), "data", "describeTypes.json")
    try:
        with open(path) as fh:
            data = json.load(fh)
        types = (data.get("result", data) or {}).get("types", [])
        return sorted(set(types), key=str.lower)
    except Exception:
        logger.exception("Could not load local MISP attribute types")
        return []


def _attr_tag_names(attr, event):
    names = [t.get("name", "") for t in (attr.get("Tag") or [])]
    names += [t.get("name", "") for t in (event.get("Tag") or [])]
    return [n for n in names if n]


def _attributes_from(raw):
    """The attribute list out of a PyMISP attribute search response. A server
    that refuses the search, as with a revoked key, raises rather than reading
    as one with nothing to find."""
    if not isinstance(raw, dict):
        return raw or []
    _check(raw, "attribute search")
    attrs = raw.get("Attribute")
    if attrs is None and "response" in raw:
        attrs = (raw["response"] or {}).get("Attribute", [])
    return attrs or []


def _tag_filtered(attrs, filters):
    """Return the attributes passing the feed's tag include/exclude filters.

    The query asks MISP for the same thing, so this normally keeps every row it
    is given. It stays because a feed can span several MISP servers and the
    filter has to mean the same on all of them.
    """
    tags_inc = filters.get("tags_include") or []
    tags_exc = filters.get("tags_exclude") or []
    kept = []
    for a in attrs:
        if isinstance(a, dict) and "Attribute" in a:
            a = a["Attribute"]
        if tags_inc or tags_exc:
            tag_names = _attr_tag_names(a, a.get("Event") or {})
            if tags_inc and not all(t in tag_names for t in tags_inc):
                continue
            if tags_exc and any(t in tag_names for t in tags_exc):
                continue
        kept.append(a)
    return kept


# How many indicators a query returns when it does not say. This sizes the
# result table, and the exports follow it unless they ask for everything.
DEFAULT_INDICATOR_LIMIT = 100

# The most one search asks a server for. Every attribute arrives with its event
# and the result set is held in memory whole, so 10000 rows is already a few
# hundred MB, and a feed reading several servers holds that much again for each
# of them before the values are de-duplicated.
MAX_SEARCH_LIMIT = 10000


def indicator_limit(filters) -> int:
    """How many indicators a query fetches: its own limit, defaulted and capped.

    MISP is asked for exactly this many, so it is also the number a result is
    truncated to. A stored limit that is not a number falls back to the default,
    as the form parser does, rather than taking the page down with it.
    """
    try:
        limit = int(filters.get("limit") or DEFAULT_INDICATOR_LIMIT)
    except (TypeError, ValueError):
        limit = DEFAULT_INDICATOR_LIMIT
    return max(1, min(limit, MAX_SEARCH_LIMIT))


def _complex_query(and_parameters: list | None = None,
                   not_parameters: list | None = None) -> dict:
    """PyMISP's tag query builder, called without a connection.

    It owns the shape MISP expects, but PyMISP only offers it as a method on a
    connection, and the feed page builds the same query with no server to talk
    to. It reads nothing off self, so it is handed None.
    """
    return PyMISP.build_complex_query(None, and_parameters=and_parameters,
                                      not_parameters=not_parameters)


# zsazsa's own records (feeds, stakeholders, requirements, products) are events
# on its own MISP in these two namespaces. Their attributes are not indicators,
# and a feed's object holds the token of its public URL, so a broad query on
# that MISP would hand one feed's consumer the URLs of the others. Collected
# intelligence there, manual entries and newsletters, is tagged otherwise.
_OWN_RECORD_TAG_PREFIXES = ("zsazsa:type=", PRODUCT_TAG_PREFIX)


def _is_own_record(tag_names) -> bool:
    return any(t.startswith(_OWN_RECORD_TAG_PREFIXES) for t in tag_names)


def _indicator_search_kwargs(filters):
    """Build the PyMISP attribute-search kwargs from a feed's filter dict.

    Shared by search_indicators (execution) and pymisp_query_string (display)
    so the query shown to the user is exactly the one that runs.
    """
    kwargs = {
        "controller": "attributes",
        # Plain json, not PyMISP objects: a feed pulls up to MAX_SEARCH_LIMIT
        # attributes with their events and reads a handful of fields off each,
        # which is the case PyMISP's warning about pythonify and RAM describes.
        "pythonify": False,
        "include_context": True,
        "limit": indicator_limit(filters),
    }
    if filters.get("value"):
        kwargs["value"] = filters["value"]
    if filters.get("types"):
        kwargs["type_attribute"] = list(filters["types"])
    if filters.get("to_ids") in ("yes", "no"):
        kwargs["to_ids"] = 1 if filters["to_ids"] == "yes" else 0
    if filters.get("published") in ("yes", "no"):
        kwargs["published"] = filters["published"] == "yes"
    if filters.get("enforce_warninglist") == "yes":
        kwargs["enforce_warninglist"] = True
    org_terms = list(filters.get("orgs_include") or []) + [f"!{o}" for o in filters.get("orgs_exclude") or []]
    if org_terms:
        kwargs["org"] = org_terms
    # A flat list of tags is an OR, and MISP applies the limit to that, so two
    # included tags could cut every attribute with both out of the answer.
    # The complex query asks for every included tag and none of the excluded.
    # zsazsa's own records are always excluded, here so that the limit and the
    # count leave them out too, and again in _parse_attribute_rows for a MISP
    # that does not apply this.
    tags_inc = list(filters.get("tags_include") or [])
    tags_exc = list(filters.get("tags_exclude") or []) + [f"{p}%" for p in _OWN_RECORD_TAG_PREFIXES]
    kwargs["tags"] = _complex_query(and_parameters=tags_inc, not_parameters=tags_exc)
    event_terms = list(filters.get("events_include") or []) + [f"!{e}" for e in filters.get("events_exclude") or []]
    if event_terms:
        kwargs["eventid"] = event_terms

    # Attribute timestamp window: a relative quick value wins; otherwise a date range.
    quick = filters.get("attr_last") or ""
    attr_after = filters.get("attr_after") or ""
    attr_before = filters.get("attr_before") or ""
    if quick == "today":
        # Since midnight, which the relative shorthand cannot express.
        kwargs["timestamp"] = date.today().isoformat()
    elif quick:
        kwargs["timestamp"] = quick
    elif attr_after and attr_before:
        kwargs["timestamp"] = [attr_after, attr_before]
    elif attr_after:
        kwargs["timestamp"] = attr_after
    elif attr_before:
        kwargs["timestamp"] = ["1970-01-01", attr_before]

    # Event date window (the event's `date` field). Unlike `timestamp`, MISP's
    # event-date `from`/`to` do NOT accept relative shorthand, so a quick range
    # (number of days back) is converted to an absolute date here.
    event_last = filters.get("event_last")
    if event_last:
        try:
            kwargs["date_from"] = (date.today() - timedelta(days=int(event_last))).isoformat()
        except (TypeError, ValueError):
            pass
    else:
        if filters.get("event_after"):
            kwargs["date_from"] = filters["event_after"]
        if filters.get("event_before"):
            kwargs["date_to"] = filters["event_before"]

    # No sort/direction: MISP attribute restSearch does not honour them, so the
    # newest-first ordering is applied to the fetched rows in search_indicators.
    return kwargs


# The order the search arguments are written out in, for the card and the script.
_PYMISP_ARG_ORDER = ["controller", "value", "type_attribute", "to_ids", "published", "enforce_warninglist",
                     "org", "tags", "eventid", "timestamp", "date_from", "date_to",
                     "limit", "include_context", "pythonify"]


def pymisp_query_string(filters):
    """A copy-pasteable representation of the PyMISP call the feed will run."""
    kwargs = _indicator_search_kwargs(filters)
    lines = ["misp.search("]
    for key in _PYMISP_ARG_ORDER:
        if key in kwargs:
            lines.append(f"    {key}={kwargs[key]!r},")
    lines.append(")")
    return "\n".join(lines)


_PYMISP_SCRIPT_HEAD = '''#!/usr/bin/env python3
"""Run an indicator feed exported from zsazsa against a MISP server.

The search below is the one the feed runs in zsazsa. Which server to ask and
the key to ask it with come from the environment, so this file holds neither:

    MISP_URL          the MISP server, e.g. https://misp.example.org
    MISP_KEY          an API key on that server
    MISP_VERIFY_CERT  "false" to skip the TLS certificate check (default: true)

    python3 this-script.py          one value per line, each value once
    python3 this-script.py --csv    every matching attribute, as CSV

A saved feed's TLP is printed on stderr when the script runs.

Needs PyMISP: pip install pymisp
"""

import argparse
import csv
import os
import sys
from datetime import date, timedelta  # noqa: F401  (used by relative date ranges)

from pymisp import PyMISP

# The feed as it stood in zsazsa when this script was written.
'''

_PYMISP_SCRIPT_TAIL = '''

def cell(value):
    """A CSV cell, quoted so a spreadsheet does not run it as a formula."""
    text = "" if value is None else str(value)
    return "'" + text if text.startswith(FORMULA_START) else text


def attributes(raw):
    """The attribute list out of a PyMISP attribute search response."""
    if isinstance(raw, dict) and raw.get("errors"):
        sys.exit(f"MISP refused the search: {raw['errors']}")
    if isinstance(raw, dict):
        raw = raw.get("Attribute", (raw.get("response") or {}).get("Attribute", []))
    return [a.get("Attribute", a) for a in raw or []]


def main():
    parser = argparse.ArgumentParser(description=f"Indicator feed {FEED['id']}: {FEED['name']}")
    parser.add_argument("--csv", action="store_true", help="every matching attribute, as CSV")
    args = parser.parse_args()
    url, key = os.environ.get("MISP_URL"), os.environ.get("MISP_KEY")
    if not url or not key:
        sys.exit("Set MISP_URL and MISP_KEY to the MISP server and an API key on it.")
    verify = os.environ.get("MISP_VERIFY_CERT", "true").strip().lower() not in ("0", "false", "no", "off")
    # On stderr, so the values and the CSV on stdout stay clean for whatever reads them.
    if FEED["tlp"]:
        print(f"TLP:{FEED['tlp'].upper()} - handle the output of {FEED['id']} according to "
              "this classification.", file=sys.stderr)
    attrs = attributes(search(PyMISP(url, key, ssl=verify)))
    # Newest first, as the feed lists them: MISP does not sort an attribute search.
    attrs.sort(key=lambda a: int(a.get("timestamp") or 0), reverse=True)
    if args.csv:
        writer = csv.writer(sys.stdout)
        writer.writerow(["Event ID", "Event title", "Creator org", "Event date",
                         "Attribute timestamp", "Type", "Value", "to_ids"])
        for a in attrs:
            event = a.get("Event") or {}
            writer.writerow([cell(v) for v in (
                a.get("event_id") or event.get("id", ""), event.get("info", ""),
                (event.get("Orgc") or {}).get("name", ""), event.get("date", ""),
                a.get("timestamp", ""), a.get("type", ""), a.get("value", ""),
                str(a.get("to_ids")).lower() in ("1", "true"))])
    else:
        for value in dict.fromkeys(str(a.get("value", "")) for a in attrs):
            print(value)


if __name__ == "__main__":
    main()
'''


def pymisp_script(filters, feed=None) -> str:
    """The feed as a standalone PyMISP script, to run where zsazsa is not.

    The search is the one pymisp_query_string shows. Everything a user typed,
    the feed name as much as the query values, goes in as a repr() literal and
    never into a comment or docstring, so no value can end the string it sits
    in. The relative date ranges are written as expressions rather than the
    dates they mean today, so the script stays "the last 7 days" when it runs.
    No server, key or feed token goes in: the script reads those at run time.
    """
    kwargs = _indicator_search_kwargs(filters)
    code = {key: repr(value) for key, value in kwargs.items()}
    if filters.get("attr_last") == "today":
        code["timestamp"] = "date.today().isoformat()"
    try:
        days = int(filters.get("event_last") or "")
        code["date_from"] = f"(date.today() - timedelta(days={days})).isoformat()"
    except (TypeError, ValueError):
        pass
    info = {"id": getattr(feed, "feed_id", "") or "", "name": getattr(feed, "name", "") or "",
            "tlp": getattr(feed, "tlp", "") or ""}
    lines = [f"FEED = {info!r}",
             f"GENERATED_AT = {datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')!r}",
             "",
             "# A CSV cell starting with one of these is run as a formula by a spreadsheet.",
             f"FORMULA_START = {_CSV_FORMULA_TRIGGERS!r}",
             "", "", "def search(misp):", "    return misp.search("]
    lines += [f"        {key}={code[key]}," for key in _PYMISP_ARG_ORDER if key in code]
    lines.append("    )")
    return _PYMISP_SCRIPT_HEAD + "\n".join(lines) + "\n" + _PYMISP_SCRIPT_TAIL


def _parse_attribute_rows(raw, server_id, server_label, server_url, filters):
    rows = []
    for a in _tag_filtered(_attributes_from(raw), filters):
        event = a.get("Event") or {}
        tag_names = _attr_tag_names(a, event)
        if _is_own_record(tag_names):
            continue
        ts = a.get("timestamp")
        try:
            ts_epoch = int(ts) if ts else 0
            ts_display = (datetime.fromtimestamp(ts_epoch, timezone.utc).strftime("%Y-%m-%d %H:%M")
                          if ts_epoch else "")
        except (TypeError, ValueError):
            ts_epoch, ts_display = 0, ""
        event_id = a.get("event_id") or event.get("id", "")
        event_uuid = event.get("uuid", "")
        rows.append({
            "server_id": server_id,
            "server_label": server_label,
            "attribute_id": a.get("id", ""),
            "event_id": event_id,
            "event_uuid": event_uuid,
            "event_url": f"{server_url}/events/view/{event_uuid or event_id}" if (event_uuid or event_id) else "",
            "event_title": event.get("info", ""),
            "creator_org": (event.get("Orgc") or {}).get("name", ""),
            "event_date": event.get("date", ""),
            "attribute_timestamp": ts_display,
            "_ts": ts_epoch,
            "type": a.get("type", ""),
            "value": a.get("value", ""),
            "to_ids": str(a.get("to_ids")).lower() in ("1", "true"),
            "tags": tag_names,
        })
    return rows


# The CSV layout of a result: one place, so a feed downloaded from its page, one
# pulled from its URL and one embedded in a threat actor profile all line up.
INDICATOR_FEED_COLUMNS = [
    ("server_label", "Server"),
    ("event_id", "Event ID"),
    ("event_title", "Event title"),
    ("creator_org", "Creator org"),
    ("event_date", "Event date"),
    ("attribute_timestamp", "Attribute timestamp"),
    ("type", "Type"),
    ("value", "Value"),
    ("to_ids", "to_ids"),
]


# How a feed is handed over: the plain value list, the same list with each
# value's type, the full CSV, and JSON for tooling that will not parse text.
INDICATOR_FORMATS = {
    "csv": "text/csv",
    "txt": "text/plain",
    "tsv": "text/tab-separated-values",
    "json": "application/json",
}

# What each indicator has in the JSON export: the columns of the CSV plus
# the context a tool can act on, the event uuid and URL and the tags that hold
# the TLP the indicator arrived under.
_JSON_FIELDS = ("type", "value", "to_ids", "attribute_timestamp", "tags", "server_label",
                "event_id", "event_uuid", "event_title", "creator_org", "event_date", "event_url")


def indicator_export(rows, fmt, feed=None) -> str:
    """Render result rows in one of the INDICATOR_FORMATS.

    Anything unknown gives the plain value list, which is what a feed URL has
    always returned without a format.
    """
    if fmt == "csv":
        return indicator_csv_text(rows)
    if fmt == "tsv":
        return indicator_typed_values_text(rows)
    if fmt == "json":
        return indicator_json_text(rows, feed)
    return indicator_values_text(rows)


def indicator_values_text(rows) -> str:
    """One line per unique value, in first-seen order.

    The same value can come back on several attributes and events, and a plain
    value list has no context to tell them apart. The CSV keeps them all. It no
    longer comes back from several servers: search_indicators reports a value
    once, by the first server that has it.
    """
    return "\n".join(dict.fromkeys(str(r.get("value", "")) for r in rows))


def indicator_typed_values_text(rows) -> str:
    """One `type<TAB>value` line per unique pair, in first-seen order.

    Tab-separated rather than comma-separated: values contain commas (e-mail
    subjects do), tabs they do not, so a consumer can split on the first tab.
    """
    pairs = dict.fromkeys((str(r.get("type", "")), str(r.get("value", ""))) for r in rows)
    return "\n".join(f"{t}\t{v}" for t, v in pairs)


def indicator_json_text(rows, feed=None) -> str:
    """The result as one JSON document: what it is, when it ran, and the rows.

    Every matching attribute is listed, as in the CSV, so a value seen on
    several events appears once per event with its own context, and each one
    names the server it came from and links into it.
    """
    doc = {}
    if feed is not None:
        doc["feed"] = {"id": feed.feed_id, "name": feed.name,
                       "description": feed.description, "tlp": feed.tlp}
    doc["generated_at"] = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    doc["count"] = len(rows)
    doc["indicators"] = [{f: r.get(f) for f in _JSON_FIELDS} for r in rows]
    return json.dumps(doc, indent=2)


_CSV_FORMULA_TRIGGERS = ("=", "+", "-", "@", "\t", "\r", "\n")


def _csv_safe(value) -> str:
    """One CSV cell, quoted so a spreadsheet does not run it as a formula.

    A value from MISP that starts with = + - @ or a control character is run as
    a formula when the file is opened in Excel or LibreOffice, so it gets a
    leading single quote. The quote is part of the data for anything else that
    reads the CSV, the public feed URL with ?format=csv included. The plain and
    typed-value exports are for tools rather than spreadsheets and stay as they
    are.
    """
    text = "" if value is None else str(value)
    return "'" + text if text.startswith(_CSV_FORMULA_TRIGGERS) else text


def indicator_csv_text(rows) -> str:
    """Result rows as CSV text.

    One line per matching attribute, so a value found on several events appears
    once per line with its own context, each naming the server it came from. The
    plain-text export de-duplicates instead."""
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow([header for _, header in INDICATOR_FEED_COLUMNS])
    for r in rows:
        writer.writerow([_csv_safe(r.get(key, "")) for key, _ in INDICATOR_FEED_COLUMNS])
    return buf.getvalue()


def _server_failure(exc) -> str:
    """Why one MISP server did not answer, in a few words for the page.

    The traceback belongs in the log. Matching on the class name covers
    requests, urllib3 and PyMISP without importing their exception trees.
    """
    name = type(exc).__name__
    if isinstance(exc, RuntimeError):
        return "refused the search"
    if "Timeout" in name:
        return f"did not answer within {HTTP_TIMEOUT}s"
    if "Connection" in name or "SSL" in name:
        return "could not be reached"
    return f"could not be queried ({name})"


def _refill_limit(wanted, got):
    """The limit to ask again with when the warninglist left the page short.

    MISP applies the limit and drops the warninglisted values from what it
    fetched, so asking for the limit answers short. Scale by what survived, and
    half as much again because the warninglisted share grows further down the
    set: a fifth left a limit of 100 still coming back with 91.
    """
    return min(MAX_SEARCH_LIMIT, int(wanted * wanted / max(got, 1) * 1.5) + 1)


def _no_answer_reason(clients, failures) -> str:
    """Why nothing was actually asked, or "" when a server did answer.

    An outage otherwise looks exactly like a query that matches nothing, which
    the caller must not take for an answer: the feed cache would store it, and
    the results table would claim the query found nothing. The reason reaches
    the analyst, so it says which of the two happened, and which server.
    """
    if not clients:
        if _feed_server_configs():
            return "none of the MISP servers this feed asks for can be queried"
        return "no MISP server is configured for indicator feeds"
    if len(failures) == len(clients):
        return "; ".join(failures)
    return ""


def _server_attributes(client, kwargs, wanted, sid):
    """What one server answers with, filled up to `wanted` where it can be.

    Only a query that has MISP drop the warninglisted values comes back short,
    and _refill_limit declines to raise a limit already at the cap.
    """
    attrs = _attributes_from(client.search(**kwargs))
    if not kwargs.get("enforce_warninglist") or len(attrs) >= wanted:
        return attrs
    again = _refill_limit(wanted, len(attrs))
    if again <= wanted:
        return attrs
    try:
        return _attributes_from(client.search(**dict(kwargs, limit=again)))
    except Exception:
        # A short page beats no page: the first answer still stands.
        logger.exception("Indicator refill failed on server %s", sid)
        return attrs


def search_indicators(filters, server_ids=None, limit=None):
    """Run the attribute search across the selected MISP servers and merge.

    `server_ids` selects which configured servers to query (default: all
    enabled). Each server contributes at most the query's limit, and a value on
    more than one of them is reported once, by the first server in the list that
    has it: the same indicator twice with different context is not two
    indicators. Rows name the server they came from and a URL into it, and are
    sorted by attribute timestamp, newest first.

    `limit` replaces the query's own limit. The exports pass MAX_SEARCH_LIMIT to
    fetch everything that matches, since the stored limit sizes the result table
    rather than the feed.
    """
    kwargs = _indicator_search_kwargs(filters)
    if limit:
        kwargs["limit"] = limit
    wanted = kwargs["limit"]
    clients = _indicator_feed_clients(server_ids)
    rows, failures, seen = [], [], set()
    for sid, label, url, client in clients:
        try:
            attrs = _server_attributes(client, kwargs, wanted, sid)
        except Exception as exc:
            logger.exception("Indicator search failed on server %s", sid)
            failures.append(f"{label} {_server_failure(exc)}")
            continue
        found = _parse_attribute_rows(attrs, sid, label, url, filters)[:wanted]
        # Duplicates within one server stay: those are separate attributes on
        # separate events, which the CSV is there to show.
        rows.extend(r for r in found if r["value"] not in seen)
        seen.update(r["value"] for r in found)
    reason = _no_answer_reason(clients, failures)
    if reason:
        raise RuntimeError(reason)
    rows.sort(key=lambda r: r["_ts"], reverse=True)
    return rows


# An indicator lookup from a report answers with at most this many attributes.
LOOKUP_LIMIT = 50


def lookup_servers():
    """The servers an indicator in a report can be looked up on, as id, label
    and url: the scraper and every enabled MISP server of the data collection,
    each once. Not zsazsa's own store. Config only, no request."""
    return [{"id": _server_id(s), "label": s.get("label") or s["url"], "url": s["url"].rstrip("/")}
            for s in _distinct_servers(_collection_servers())]


def lookup_server_label(server):
    """How a lookup names where it looked: a server's label, "every server" for
    "all", or None for a server it cannot look on."""
    if server == "all":
        return "every server"
    return next((s["label"] for s in lookup_servers() if s["id"] == server), None)


def lookup_indicator(value, server="all"):
    """The to_ids attributes of published events that hold this value, on one
    server, by its id, or on "all".

    Returns (rows, more, failures): the indicator feed's rows, newest first and
    at most LOOKUP_LIMIT, each linking to the event on the server it came from;
    whether a server had more; and the servers that did not answer. zsazsa's own
    records are left out, as in a feed. When no server answers it raises.
    """
    servers = [s for s in _distinct_servers(_collection_servers()) if server in ("all", _server_id(s))]
    if not servers:
        raise RuntimeError("no MISP server to look it up on")
    kwargs = _indicator_search_kwargs({"value": value, "to_ids": "yes", "published": "yes", "limit": LOOKUP_LIMIT})
    rows, failures, more, seen = [], [], False, set()
    for s in servers:
        sid, label = _server_id(s), s.get("label") or s["url"]
        try:
            attrs = _attributes_from(_feed_client(s).search(**kwargs))
        except Exception as exc:
            logger.warning("Indicator lookup failed on server %r: %s", sid, exc)
            failures.append(f"{label} {_server_failure(exc)}")
            continue
        more = more or len(attrs) >= LOOKUP_LIMIT
        # The same event synced to two servers is one answer, from the first.
        for row in _parse_attribute_rows(attrs, sid, label, s["url"].rstrip("/"), {}):
            key = (row["event_uuid"], row["type"], row["value"])
            if key not in seen:
                seen.add(key)
                # What a product's text it goes into has to be cleared for.
                row["tlp"] = event_tlp(row["tags"])
                # Without a tag it counts as amber, and the page says it has none.
                row["tlp_tagged"] = any(t.lower().startswith("tlp:") for t in row["tags"])
                rows.append(row)
    if len(failures) == len(servers):
        raise RuntimeError("; ".join(failures))
    rows.sort(key=lambda r: r["_ts"], reverse=True)
    return rows[:LOOKUP_LIMIT], more or len(rows) > LOOKUP_LIMIT, failures


def _md_cell(text) -> str:
    """Text from MISP for a Markdown table cell: on one line, and nothing in it
    read as Markdown or HTML where the report is shown."""
    return re.sub(r"([\\`*_{}\[\]()<>#!|~])", r"\\\1", " ".join(str(text or "").split()))


def lookup_report_content(value, where, rows, more, failures=(), heading=True) -> str:
    """The Markdown of a lookup: what was asked, where and when, the servers
    that did not answer, and the answer as the page showed it. As a report
    added to an event it has a heading; put into a product's text it has not."""
    when = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    asked = f"Looked up on {_md_cell(where)} on {when}, in published events, attributes with to_ids set."
    lines = ([f"# Lookup of {_md_cell(value)}", "", asked, ""] if heading
             else [f"**Lookup of {_md_cell(value)}.** {asked}", ""])
    lines += [f"{_md_cell(f)}, so it is not in this answer." for f in failures] + ([""] if failures else [])
    if not rows:
        return "\n".join(lines + ["Nothing found."]) + "\n"
    lines += ["| Event ID | Event title | Creator org | Value | Event date | Attribute timestamp | Type | Server |",
              "| --- | --- | --- | --- | --- | --- | --- | --- |"]
    for r in rows:
        event = _md_cell(r["event_id"])
        if r["event_url"].startswith(("https://", "http://")):
            event = f"[{event}]({r['event_url']})"
        lines.append("| " + " | ".join([event] + [_md_cell(r[f]) for f in (
            "event_title", "creator_org", "value", "event_date", "attribute_timestamp", "type", "server_label")]) + " |")
    if more:
        lines += ["", f"The answer stops at {LOOKUP_LIMIT} attributes; there are more."]
    return "\n".join(lines) + "\n"


def cve_report_content(cve_id, info, heading=True) -> str:
    """The Markdown of a CVE lookup at Vulnerability-Lookup, as a report added to
    an event (with a heading) or put into a product's text (without)."""
    when = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    facts = [("CVSS", " ".join(x for x in (info.get("cvss_score"), info.get("cvss_severity")) if x)),
             ("CVSS vector", info.get("cvss_vector")), ("CISA KEV", info.get("cisa_kev")),
             ("Exploit", info.get("exploit_availability")),
             ("Affected", ", ".join(info.get("products") or [])), ("Versions", ", ".join(info.get("versions") or [])),
             ("Weakness", ", ".join(info.get("cwes") or []))]
    asked = f"Looked up at Vulnerability-Lookup (vulnerability.circl.lu) on {when}."
    lines = [f"# {cve_id}", "", asked, ""] if heading else [f"**{cve_id}.** {asked}", ""]
    if not info:
        return "\n".join(lines + ["Vulnerability-Lookup does not have it."]) + "\n"
    if info.get("title"):
        lines += [_md_cell(info["title"]), ""]
    if info.get("description"):
        lines += [_md_cell(info["description"]), ""]
    lines += [f"- **{name}:** {_md_cell(text)}" for name, text in facts if text]
    refs = [u for u in info.get("references") or [] if str(u).startswith(("https://", "http://"))]
    if refs:
        lines += ["", "References:", ""] + [f"- <{u}>" for u in refs if not any(c in u for c in "<> ")]
    return "\n".join(lines) + "\n"


def count_indicators(filters, server_ids=None, cap=100000):
    """Total attributes matching the query across the selected servers.

    MISP cannot sort attribute search, so the result table only sorts the
    fetched page. This count tells the analyst how many match in total (so they
    know whether the limit truncates the set). It counts attributes rather than
    unique values, as the table and the CSV do, except across servers: a value
    on two servers is one indicator to the feed and is counted once, by the
    first server that has it. The `text` export de-duplicates the rest.

    The tag filters are refined locally, exactly as the rows are, so the total
    matches what the table shows. That needs the attribute and event tags, so
    the heavier `include_context` is only asked for when a tag filter is set.

    `capped` says whether any server's fetch hit its limit before the refinement,
    meaning the real total can be higher than the number returned.
    """
    kwargs = _indicator_search_kwargs(filters)
    if filters.get("tags_include") or filters.get("tags_exclude"):
        # Each row then comes with its event, which MAX_SEARCH_LIMIT is sized for.
        kwargs["limit"] = min(cap, MAX_SEARCH_LIMIT)
    else:
        kwargs["limit"] = cap
        kwargs.pop("include_context", None)
    clients = _indicator_feed_clients(server_ids)
    total, capped, failures, seen = 0, False, [], set()
    for sid, label, _url, client in clients:
        try:
            attrs = _attributes_from(client.search(**kwargs))
        except Exception as exc:
            logger.exception("Indicator count failed on server %s", sid)
            failures.append(f"{label} {_server_failure(exc)}")
            continue
        if len(attrs) >= kwargs["limit"]:
            capped = True
        kept = _tag_filtered(attrs, filters)
        # The table reports a value once, by the first server that has it, so a
        # total that counted it on every server would not be the same total.
        total += sum(1 for a in kept if a.get("value") not in seen)
        seen.update(a.get("value") for a in kept)
    reason = _no_answer_reason(clients, failures)
    if reason:
        raise RuntimeError(reason)
    return total, capped


# ── Feedback (event reports tagged curation:feedback) ────────────────────────

TAG_FEEDBACK = 'curation:feedback'


def list_product_feedback(event_uuid):
    """Return event reports tagged or named as feedback for the given event."""
    misp = _misp()
    try:
        event = misp.get_event(event_uuid, pythonify=True)
    except Exception as exc:
        logger.warning("get_event %s for feedback failed: %s", event_uuid, exc)
        return []
    if not event or isinstance(event, dict):
        return []
    reports = []
    for er in getattr(event, "event_reports", []) or []:
        name = getattr(er, "name", "") or ""
        if name.startswith("feedback"):
            ts = getattr(er, "timestamp", None)
            reports.append(SimpleNamespace(
                id=er.id,
                uuid=er.uuid,
                name=name,
                content=getattr(er, "content", "") or "",
                timestamp=ts,
                created_at=_report_timestamp(ts),
            ))
    reports.sort(key=lambda r: r.created_at or datetime.min)
    return reports


def _report_timestamp(ts):
    """Parse a MISP event-report timestamp (datetime, epoch int or str) to a
    naive UTC datetime, or None. Normalising to naive keeps values comparable
    when sorting (PyMISP returns tz-aware datetimes, the epoch path is naive)."""
    if isinstance(ts, datetime):
        return ts.replace(tzinfo=None) if ts.tzinfo else ts
    if ts in (None, ""):
        return None
    try:
        return datetime.fromtimestamp(int(ts), timezone.utc).replace(tzinfo=None)
    except (ValueError, TypeError, OSError):
        return None


def report_date(report) -> str:
    """Date shown next to an event report title, empty when it has none.

    A report has only a timestamp, which MISP moves on every edit, so this
    is when it was last written rather than when it was first attached.
    """
    ts = _report_timestamp(getattr(report, "timestamp", None))
    return ts.strftime("%Y-%m-%d") if ts else ""


def add_product_feedback(event_uuid, author, rating, comment, published=False):
    """Append a feedback event report and tag the event.

    MISP unpublishes an event when a report is added to it, so one that was
    ``published`` is published again. False when MISP refused that.
    """
    from pymisp import MISPEventReport

    misp = _misp()
    er = MISPEventReport()
    er.name = f"feedback: {author or 'anonymous'} ({rating or 'n/a'})"
    body_lines = [
        f"**Rating:** {rating or 'n/a'}",
        f"**Author:** {author or 'anonymous'}",
        "",
        comment or "",
    ]
    er.content = "\n".join(body_lines)
    _check(misp.add_event_report(event_uuid, er), "add feedback report")
    # Tag the event so it is easy to discover in MISP
    try:
        misp.tag(event_uuid, TAG_FEEDBACK)
    except Exception as exc:
        logger.warning("tag %s with feedback failed: %s", event_uuid, exc)
    return publish_event(misp, event_uuid, f"{event_uuid} again after its feedback") if published else True


def list_pending_feedback_products(fias=None, veas=None):
    """Published flash intel alerts and vulnerability advisories that asked for
    feedback by a deadline but have not received any yet.

    Products without a feedback deadline are never included. "Received" is judged
    from the feedback tag on the event, so this stays to a few MISP searches
    rather than one lookup per product. ``fias`` and ``veas`` are every alert
    and advisory, for a caller that has them already.
    """
    misp = _misp()
    have_feedback = set()
    try:
        fb_events = _search_all(misp, tags=[TAG_FEEDBACK], metadata=True, pythonify=True)
        if fb_events and not isinstance(fb_events, dict):
            have_feedback = {e.uuid for e in fb_events}
    except Exception:
        logger.exception("feedback-tag search failed")

    today = datetime.now(timezone.utc).date()
    pending = []
    for kind, items in (("flash-intel", list_fias() if fias is None else fias),
                        ("vea", list_veas() if veas is None else veas)):
        for p in items:
            if not p.feedback_deadline or not p.published or p.uuid in have_feedback:
                continue
            pending.append(SimpleNamespace(
                kind=kind,
                uuid=p.uuid,
                product_id=p.fia_id if kind == "flash-intel" else p.vea_id,
                title=p.title or "(untitled)",
                deadline=p.feedback_deadline,
                days_left=(p.feedback_deadline - today).days,
                overdue=p.feedback_deadline < today,
            ))
    pending.sort(key=lambda p: p.deadline)
    return pending


def products_to_review(fias=None, veas=None):
    """Per kind of product, how many wait for a review and how many are drafts.

    Kinds with neither are left out, and the rest follow the Products menu.
    ``fias`` and ``veas`` are every alert and advisory, for a caller that has
    them already.
    """
    from webapp import campaigns

    in_review = {FIA_REVIEW_PENDING, VEA_REVIEW_PENDING, DER_REVIEW_PENDING,
                 TLR_REVIEW_INTERNAL, TLR_REVIEW_STAKEHOLDER}
    kinds = (
        ("briefing", [b.review_state for b in list_briefings()]),
        ("threat-landscape", [t.review_state for t in list_tlrs()]),
        ("flash-intel", [f.review_state for f in (list_fias() if fias is None else fias)]),
        ("vea", [v.review_state for v in (list_veas() if veas is None else veas)]),
        # A profile has a status, Draft or Published, rather than a review state.
        ("threat-actor-profile", [t.status.lower() for t in list_threat_actor_profiles()]),
        ("campaign", [c.review_state for c in campaigns.list_campaigns()]),
        ("detection-eng", [d.review_state for d in list_ders()]),
    )
    counts = []
    for kind, states in kinds:
        review = sum(state in in_review for state in states)
        drafts = states.count("draft")
        if review or drafts:
            counts.append(SimpleNamespace(kind=kind, review=review, drafts=drafts, total=review + drafts))
    return counts


# ── Cross-entity queries ──────────────────────────────────────────────────────

def pirs_for_stakeholder(stakeholder_uuid):
    return [p for p in list_pirs() if p.owner_uuid == stakeholder_uuid]


def girs_for_stakeholder(stakeholder_uuid):
    return [g for g in list_girs() if g.owner_uuid == stakeholder_uuid]


def records_owned_by_stakeholders(pirs=None, girs=None, strict=False):
    """{stakeholder UUID: ids of the PIRs, GIRs and RFIs it owns}.

    An owner is kept by UUID, so a stakeholder in here cannot be deleted
    without leaving those records pointing at nothing. A caller that has the
    PIRs and GIRs already passes them, so MISP is not searched for them twice.
    With ``strict``, as a delete asks, a list MISP could not give raises.
    """
    pirs = list_pirs(strict) if pirs is None else pirs
    girs = list_girs(strict) if girs is None else girs
    owned = {}
    for owner_uuid, record_id in ([(p.owner_uuid, p.pir_id) for p in pirs]
                                  + [(g.owner_uuid, g.gir_id) for g in girs]
                                  + [(r.owner_uuid, r.rfi_id) for r in list_rfis(strict)]):
        if owner_uuid:
            owned.setdefault(owner_uuid, []).append(record_id)
    return owned


def _matches_distribution_entry(entries, stakeholder_uuid, stakeholder_name="", stakeholder_email=""):
    """Return True when a stakeholder is explicitly listed in a distribution list.

    Distribution entries are now stakeholder UUIDs, but legacy data may still
    contain names or contact values.
    """
    values = {
        (stakeholder_uuid or "").strip().lower(),
        (stakeholder_name or "").strip().lower(),
        (stakeholder_email or "").strip().lower(),
    }
    values.discard("")
    if not values:
        return False
    for raw in entries or []:
        if (raw or "").strip().lower() in values:
            return True
    return False


def pirs_distributed_to_stakeholder(stakeholder_uuid, stakeholder_name="", stakeholder_email=""):
    return [
        p for p in list_pirs()
        if p.owner_uuid != stakeholder_uuid
        and _matches_distribution_entry(p.distribution, stakeholder_uuid, stakeholder_name, stakeholder_email)
    ]


def girs_distributed_to_stakeholder(stakeholder_uuid, stakeholder_name="", stakeholder_email=""):
    return [
        g for g in list_girs()
        if g.owner_uuid != stakeholder_uuid
        and _matches_distribution_entry(g.distribution, stakeholder_uuid, stakeholder_name, stakeholder_email)
    ]


def requirement_counts(stakeholder, requirements):
    """(owned, listed): how many of the PIRs or GIRs in ``requirements`` the
    stakeholder owns, and how many more have it in their distribution, whatever
    their status, as the stakeholder's own page lists them."""
    owned = sum(1 for r in requirements if r.owner_uuid == stakeholder.uuid)
    listed = sum(1 for r in requirements if r.owner_uuid != stakeholder.uuid and _matches_distribution_entry(
        r.distribution, stakeholder.uuid, stakeholder.name, stakeholder.email))
    return owned, listed


def linked_pir_uuids(event) -> set:
    """The PIRs a product event answers, as its object records them: one
    linked-pir-uuid, the linked-pir-uuids list of a threat landscape report, or
    the linked-requirement-uuids of an alert the analyser made, which can name
    GIRs too."""
    linked = set()
    for obj in event.objects:
        for attr in obj.attributes:
            if attr.object_relation == "linked-pir-uuid":
                linked.add(attr.value)
            elif attr.object_relation in ("linked-pir-uuids", "linked-requirement-uuids"):
                linked.update(_json_list(attr.value))
    return linked


def products_for_stakeholder(stakeholder, pirs, girs, limit=20):
    """The recent products on a stakeholder's page.

    ``pirs`` and ``girs`` are the requirements the stakeholder owns or is on the
    distribution of. A product is listed when it answers one of those PIRs, or
    its title or a tag names one of them, or when it is an approved alert or
    advisory, or a published briefing, of a type the stakeholder subscribes to.
    Only products last changed on or after the day the stakeholder was created
    are listed, so a new stakeholder does not start with the products from
    before them.
    """
    needles = {p.pir_id for p in pirs} | {g.gir_id for g in girs} | {r.uuid for r in pirs + girs}
    needles.discard("")
    subscribed_products = set(stakeholder.products)
    events = []
    if needles or subscribed_products:
        filters = {}
        if stakeholder.created_at:
            filters["timestamp"] = int(stakeholder.created_at.replace(tzinfo=timezone.utc).timestamp())
        try:
            events = _search_all(_misp(), tags=['zsazsa:ctiproduct="%"'], metadata=False, pythonify=True, **filters)
        except Exception as exc:
            logger.warning("products_for_stakeholder MISP search failed: %s", exc)
        if isinstance(events, dict):
            events = []
    changed_since = {ev.uuid for ev in events}

    matches = []
    for ev in events:
        info = ev.info or ""
        ev_tags = [t.name for t in (getattr(ev, "tags", []) or [])]
        if (linked_pir_uuids(ev) & needles or any(n in info for n in needles)
                or any(n in t for n in needles for t in ev_tags)):
            ptype = ""
            for t in ev_tags:
                if t.startswith('zsazsa:ctiproduct='):
                    ptype = t.split('=', 1)[1].strip('"')
                    break
            matches.append(SimpleNamespace(
                uuid=ev.uuid,
                info=info,
                date=str(ev.date) if ev.date else "",
                product_type=ptype,
                misp_url=f"{config.MISP_WEBAPP_URL}/events/view/{ev.uuid}",
            ))

    # Include directly delivered products for subscribed product types.
    if "Daily threat briefing" in subscribed_products:
        for briefing in list_briefings():
            if getattr(briefing, "review_state", "") != BRIEFING_REVIEW_PUBLISHED:
                continue
            title = (getattr(briefing, "title", "") or "").strip()
            date_value = getattr(briefing, "date", "") or ""
            info = f"[zsazsa:briefing] {title}" if title else f"[zsazsa:briefing] Daily threat briefing {date_value}"
            matches.append(SimpleNamespace(
                uuid=briefing.uuid,
                info=info,
                date=date_value,
                product_type="daily-briefing",
                misp_url=briefing.misp_url,
            ))

    if "Flash intel alert" in subscribed_products:
        for fia in list_fias(review_state=FIA_REVIEW_APPROVED):
            title = (getattr(fia, "title", "") or "").strip()
            info = f"[zsazsa:fia] {title}" if title else f"[zsazsa:fia] {fia.fia_id}"
            date_value = ""
            created_at = getattr(fia, "created_at", None)
            if created_at:
                date_value = created_at.strftime("%Y-%m-%d")
            matches.append(SimpleNamespace(
                uuid=fia.uuid,
                info=info,
                date=date_value,
                product_type="flash-intel",
                misp_url=fia.misp_url,
            ))

    if "Vulnerability advisory" in subscribed_products:
        for vea in list_veas(review_state=VEA_REVIEW_APPROVED):
            title = (getattr(vea, "title", "") or "").strip()
            info = f"[zsazsa:vea] {title}" if title else f"[zsazsa:vea] {vea.vea_id}"
            date_value = ""
            created_at = getattr(vea, "created_at", None)
            if created_at:
                date_value = created_at.strftime("%Y-%m-%d")
            matches.append(SimpleNamespace(
                uuid=vea.uuid,
                info=info,
                date=date_value,
                product_type="vea",
                misp_url=vea.misp_url,
            ))

    # De-duplicate by UUID and keep the newest items first.
    deduped = []
    seen = set()
    for item in sorted(matches, key=lambda r: (r.date or ""), reverse=True):
        if item.uuid in seen or item.uuid not in changed_since:
            continue
        seen.add(item.uuid)
        deduped.append(item)
        if len(deduped) >= limit:
            break
    return deduped


# ── Flash Intel Alert (FIA) CRUD ──────────────────────────────────────────────

# Workflow review states for FIA drafts
FIA_REVIEW_DRAFT = "draft"
FIA_REVIEW_PENDING = "pending-review"
FIA_REVIEW_APPROVED = "approved"
FIA_REVIEW_REJECTED = "rejected"
FIA_REVIEW_STATES = [
    FIA_REVIEW_DRAFT,
    FIA_REVIEW_PENDING,
    FIA_REVIEW_APPROVED,
    FIA_REVIEW_REJECTED,
]

FIA_AUDIENCES = list(STAKEHOLDER_ROLES)
# Least to most restrictive, so a clearance covers every level at or below its own.
_TLP_RANK = {level: i for i, level in enumerate(TLP_LEVELS)}
FIA_RELIABILITIES = ["A", "B", "C", "D", "E", "F"]
FIA_CREDIBILITIES = ["1", "2", "3", "4", "5", "6"]

# Estimative-language confidence, from the MISP estimative-language taxonomy
# (confidence-in-analytic-judgment predicate). Stored as the lower-case value;
# the description is shown as help text.
ESTIMATIVE_CONFIDENCE = [
    ("low", "Low", "Uncorroborated information from good or marginal sources. Many assumptions. Mostly weak logical inferences."),
    ("moderate", "Moderate", "Partially corroborated information from good sources. Several assumptions. Mix of strong and weak inferences."),
    ("high", "High", "Well-corroborated information from proven sources. Minimal assumptions. Strong logical inferences and methods."),
]

_ROLE_ALIASES = {
    "soc": "SOC",
    "ir": "Incident Response",
    "incident response": "Incident Response",
    "cti": "Cyber Threat Intelligence",
    "cyber threat intelligence": "Cyber Threat Intelligence",
    "threat hunting": "Threat Hunting",
    "detection eng.": "Detection Engineering",
    "detection engineering": "Detection Engineering",
    "vm": "Vulnerability Management",
    "vulnerability management": "Vulnerability Management",
    "third party risk management": "Third Party Risk Management",
    "it security": "IT Security",
    "executive": "CISO / Leadership",
    "ciso / leadership": "CISO / Leadership",
    "other": "Other",
}


def _canonical_role(value: str) -> str:
    if not value:
        return ""
    v = value.strip()
    if not v:
        return ""
    if v in STAKEHOLDER_ROLES:
        return v
    return _ROLE_ALIASES.get(v.lower(), v)


def _split_lines(s):
    """Split a textarea value into a stripped non-empty list of lines."""
    if not s:
        return []
    return [ln.strip() for ln in s.splitlines() if ln.strip()]


def _clean_source_hints(raw, allowed_uuids):
    """Filter a raw {uuid: source_id} mapping to the allowed UUID set."""
    out = {}
    if not isinstance(raw, dict):
        return out
    allowed = set(allowed_uuids or [])
    for key, value in raw.items():
        uid = _extract_uuid(str(key))
        source_id = str(value or "").strip()
        if uid and source_id and uid in allowed:
            out[uid] = source_id
    return out


def _parse_source_uuid_blob(raw):
    """Parse the stored source-event-uuid attribute, which may be a JSON list or a single UUID."""
    if not raw:
        return []
    try:
        parsed = json.loads(raw)
    except Exception:
        return [u for u in [_extract_uuid(raw)] if u]
    if isinstance(parsed, list):
        items = parsed
    elif parsed:
        items = [str(parsed)]
    else:
        items = []
    return [u for u in (_extract_uuid(v) for v in items) if u]


def _normalise_source_uuids_and_hints(source_uuids_raw, source_event_uuid_raw, source_hints_raw):
    """Return cleaned source UUID list and UUID->source_id hints map."""
    source_uuids = [_extract_uuid(str(v)) for v in (source_uuids_raw or [])]
    source_uuids = [u for u in source_uuids if u]
    if not source_uuids and source_event_uuid_raw:
        first = _extract_uuid(str(source_event_uuid_raw))
        if first:
            source_uuids = [first]
    return source_uuids, _clean_source_hints(source_hints_raw, source_uuids)


def _connect_on_use(connect, name):
    """A client() that connects the first time it is asked, and gives that
    answer from then on: None, with a warning, when the server cannot be
    reached."""
    @cache
    def client():
        try:
            return connect()
        except Exception as exc:
            logger.warning("skipping %s: could not connect: %s", name, exc)
            return None
    return client


def _all_source_clients():
    """Build an ordered (source_id, client, label) list: scraper, MISP_SERVERS, webapp.

    Every entry is optional. PyMISP contacts the instance while constructing
    the client, so client() connects only when a lookup gets to that server.
    A lookup that finds its events on the hinted server never waits for one
    that cannot be reached, and a server that does not answer is skipped with
    a warning.
    """
    clients = []
    if scraper_enabled():
        clients.append(("scraper", _connect_on_use(_scraper_misp, f"MISP scraper ({config.MISP_URL})"),
                        "MISP scraper"))
    for s in getattr(config, "MISP_SERVERS", []) or []:
        sid = s.get("id") or s.get("label") or ""
        url = s.get("url")
        api_key = s.get("api_key")
        if url and api_key:
            clients.append((sid, _connect_on_use(partial(_feed_client, s), f"MISP server {sid!r} ({url})"),
                            s.get("label") or url))
    # Left out only when the scraper searched above is this same server.
    if not scraper_enabled() or (config.MISP_WEBAPP_URL != config.MISP_URL
                                 and config.MISP_WEBAPP_KEY != config.MISP_KEY):
        clients.append(("webapp", _connect_on_use(_misp, f"MISP webapp store ({config.MISP_WEBAPP_URL})"),
                        "MISP webapp"))
    return clients


def _order_clients_by_hint(clients, hinted_sid="", strict_source=False):
    """Reorder a client list so the hinted source is tried first (or only, if strict).

    Manual collection sources (ids starting with "manual-") live on the webapp
    MISP and are not part of the base client list, so an unmatched hint falls
    back to _misp().
    """
    if not hinted_sid:
        return clients
    hinted = [(sid, cl, lbl) for sid, cl, lbl in clients if sid == hinted_sid]
    if not hinted:
        hinted = [(hinted_sid, _connect_on_use(_misp, f"MISP webapp store ({config.MISP_WEBAPP_URL})"),
                   hinted_sid)]
    if strict_source:
        return hinted
    return hinted + [(sid, cl, lbl) for sid, cl, lbl in clients if sid != hinted_sid]


def _try_fetch_event(misp_client, uuid):
    """Try get_event, fall back to search if it returns a 404-style error.

    Some MISP instances allow bulk search but reject direct UUID lookups due
    to distribution restrictions, so search(uuid=...) is a useful fallback.
    """
    # get_event failing is an expected case (distribution restrictions), so this
    # falls through to the search() path below rather than treating it as an error.
    try:
        fetched = misp_client.get_event(uuid, pythonify=True)
        if fetched and not isinstance(fetched, dict):
            return fetched
    except Exception as exc:
        logger.debug("get_event(%s) failed, trying search fallback: %s", uuid, exc)
    try:
        results = misp_client.search(uuid=uuid, pythonify=True, metadata=False)
        if results and not isinstance(results, dict) and len(results) > 0:
            return results[0]
    except Exception as exc:
        logger.debug("search(uuid=%s) fallback failed: %s", uuid, exc)
    return None


def resolve_source_event(ev_uuid, source_hint=""):
    """Fetch a MISP event by UUID, trying the hinted source's client first.

    Unlike fetch_source_events (which flattens events into plain dicts for the
    product-wizard accordions), this returns the live MISPEvent object together
    with the client it came from, so callers can use helpers such as
    extract_source_url / extract_story_context that expect MISPEvent
    attribute/tag objects.

    Returns (event, misp_client, source_id), or (None, None, "") when the
    event cannot be retrieved from any configured MISP instance.
    """
    uuid = _extract_uuid(str(ev_uuid))
    if not uuid:
        return None, None, ""
    import urllib3
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
    ordered = _order_clients_by_hint(_all_source_clients(), source_hint)
    for sid, client, _label in ordered:
        misp_client = client()
        if misp_client is None:
            continue
        ev = _try_fetch_event(misp_client, uuid)
        if ev is not None:
            return ev, misp_client, sid
    return None, None, ""


def live_reports(event) -> list:
    """Event reports minus the deleted ones, which MISP keeps on the event.

    Everything that counts or shows reports has to skip those, or a report
    someone removed comes back as content on a page or as a number on a button.
    """
    return [r for r in (getattr(event, "event_reports", []) or [])
            if not getattr(r, "deleted", False)]


def format_event_attributes_text(event) -> str:
    """Render an event's attributes and any report content as markdown text.

    The attributes are emitted as a markdown table so they stay structured in
    the briefing story body, while report content is appended below it.
    """
    rows = []
    for a in getattr(event, "attributes", []) or []:
        rows.append((a.value, a.type, bool(getattr(a, "to_ids", False)), ""))
    for obj in getattr(event, "objects", []) or []:
        obj_name = getattr(obj, "name", "") or "object"
        for a in getattr(obj, "attributes", []) or []:
            rows.append((a.value, a.type, bool(getattr(a, "to_ids", False)), obj_name))

    def _cell(value) -> str:
        return str(value).replace("|", "\\|").replace("\n", " ").strip()

    table_lines = []
    if rows:
        table_lines.append("| Value | Type | To IDS | Object |")
        table_lines.append("| --- | --- | --- | --- |")
        for value, type_, to_ids, obj_name in rows:
            table_lines.append(
                f"| {_cell(value)} | {_cell(type_)} | {'Yes' if to_ids else 'No'} | {_cell(obj_name)} |"
            )

    report_texts = []
    for r in live_reports(event):
        # A lookup lists other events, whatever their TLP: not story text.
        if (getattr(r, "name", "") or "").startswith(LOOKUP_REPORT_PREFIX):
            continue
        content = (getattr(r, "content", "") or "").strip()
        if content:
            report_texts.append(content)

    parts = []
    if table_lines:
        parts.append("\n".join(table_lines))
    if report_texts:
        parts.append("\n\n".join(report_texts))
    return "\n\n".join(parts)


def fetch_source_events(source_uuids, source_hints=None, strict_source=False):
    """Fetch event data for display in product wizard source event accordions.

    source_hints is an optional dict mapping uuid -> source_id.
    When provided, the matching MISP client is tried first.
    If strict_source=True, only the hinted client is queried for that UUID.

    For each UUID we try get_event first, then search(uuid=...) as a fallback
    because some MISP instances (e.g. those with distribution restrictions)
    allow bulk search but reject direct UUID lookups.

    Returns a list of dicts with keys: uuid, info, date, orgc, source_id, source_label, source_url,
    tags, reports, attributes, objects.
    """
    raw_values = list(source_uuids or [])
    source_uuids = []
    for raw in raw_values:
        uid = _extract_uuid(str(raw))
        if uid:
            source_uuids.append(uid)
    if not source_uuids:
        return []
    import urllib3
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

    hints = source_hints or {}
    all_clients = _all_source_clients()

    result = []
    for uuid in source_uuids:
        ev = ev_misp = None
        ev_source_id = ""
        ev_source_label = ""
        hinted_sid = hints.get(uuid, "")
        ordered = _order_clients_by_hint(all_clients, hinted_sid, strict_source)

        for sid, client, label in ordered:
            misp_client = client()
            if misp_client is None:
                continue
            fetched = _try_fetch_event(misp_client, uuid)
            if fetched is not None:
                ev, ev_misp, ev_source_id, ev_source_label = fetched, misp_client, sid, label
                break

        if ev is None:
            logger.debug("fetch_source_events: could not retrieve %s from any MISP client", uuid)
            continue
        orgc_name = ""
        orgc_obj = getattr(ev, "Orgc", None) or getattr(ev, "orgc", None)
        if orgc_obj:
            orgc_name = getattr(orgc_obj, "name", "") or ""
        try:
            reports = ev_misp.get_event_reports(ev.id, pythonify=True) or []
        except Exception:
            reports = []
        tags = [t.name for t in getattr(ev, "tags", []) or []]
        attrs = []
        for a in getattr(ev, "attributes", []) or []:
            attrs.append({
                "type": a.type,
                "category": getattr(a, "category", "") or "",
                "value": a.value,
                "comment": getattr(a, "comment", "") or "",
                "to_ids": bool(getattr(a, "to_ids", False)),
            })
        objects = []
        for obj in getattr(ev, "objects", []) or []:
            obj_attrs = []
            for a in getattr(obj, "attributes", []) or []:
                obj_attrs.append({
                    "relation": getattr(a, "object_relation", "") or "",
                    "type": a.type,
                    "value": a.value,
                })
            objects.append({"name": getattr(obj, "name", "") or "", "attributes": obj_attrs})
        result.append({
            "uuid": uuid,
            "info": ev.info or "",
            "date": str(ev.date) if ev.date else "",
            "orgc": orgc_name,
            "source_id": ev_source_id,
            "source_label": ev_source_label,
            "source_url": (getattr(ev_misp, "root_url", "") or "").rstrip("/"),
            "tags": tags,
            "attributes": attrs,
            "objects": objects,
            "reports": [
                {"name": getattr(r, "name", "") or "Report",
                 "content": getattr(r, "content", "") or "",
                 "date": report_date(r)}
                for r in reports
            ],
        })
    return result


# ── Manual collection source registry ───────────────────────────────────────

TAG_COLLECTION_SOURCE = 'zsazsa:type="collection-source"'


_ADMIRALTY_SOURCE_TAGS = {
    "A": 'admiralty-scale:source-reliability="a"',
    "B": 'admiralty-scale:source-reliability="b"',
    "C": 'admiralty-scale:source-reliability="c"',
    "D": 'admiralty-scale:source-reliability="d"',
    "E": 'admiralty-scale:source-reliability="e"',
    "F": 'admiralty-scale:source-reliability="f"',
}


def _collection_source_ns(event):
    """Extract a CollectionSource namespace from a MISP event."""
    obj = _get_obj(event, "zsazsa-collection-source")
    if obj is None:
        return None
    ev_tags = [t.name for t in (getattr(event, "tags", []) or [])]
    source_reliability = ""
    for tag in ev_tags:
        if tag.startswith("admiralty-scale:source-reliability="):
            val = tag.split("=", 1)[1].strip('"')
            source_reliability = val[0].upper() if val else ""
            break
    if not source_reliability:
        raw = _obj_attr(obj, "source-reliability")
        if raw:
            source_reliability = raw[0].upper()
    misp_url = (getattr(config, "MISP_WEBAPP_URL", "") or
                getattr(config, "MISP_URL", "")).rstrip("/")
    ns = SimpleNamespace(
        uuid=event.uuid,
        misp_url=f"{misp_url}/events/view/{event.uuid}",
        name=_obj_attr(obj, "name"),
        owner=_obj_attr(obj, "owner"),
        location=_obj_attr(obj, "location"),
        description=_obj_attr(obj, "description"),
        enabled=_obj_attr(obj, "enabled") != "false",
        source_reliability=source_reliability,
        # The organisation's own: its incidents and the detections of its SOC/CSIRT.
        internal=_obj_attr(obj, "internal") == "true",
    )
    return ns


def list_collection_sources(strict=False):
    """Return all manual collection source registry entries.

    An empty list when MISP cannot be searched. With ``strict`` that raises
    instead, also when the search stopped part-way, for a caller that has to
    tell a registry it could not read from one that has no sources.
    """
    misp = _misp()
    try:
        events = _search_all(misp, strict=strict, tags=[TAG_COLLECTION_SOURCE],
                             metadata=False, pythonify=True)
        if isinstance(events, dict):
            return []
    except Exception:
        if strict:
            raise
        return []
    result = []
    for ev in events or []:
        ns = _collection_source_ns(ev)
        if ns:
            result.append(ns)
    result.sort(key=lambda s: (s.name or "").lower())
    return result


def get_collection_source(uuid):
    """Fetch a single collection source entry. Returns namespace or None."""
    misp = _misp()
    try:
        ev = misp.get_event(uuid, pythonify=True)
        if not ev or isinstance(ev, dict):
            return None
        return _collection_source_ns(ev)
    except Exception:
        return None


def _collection_source_obj(data: dict, enabled: bool = True):
    obj = _build_obj("zsazsa-collection-source")
    _oa(obj, "name", (data.get("name") or "").strip())
    _oa(obj, "owner", data.get("owner", ""))
    _oa(obj, "location", data.get("location", ""))
    _oa(obj, "description", data.get("description", ""))
    _oa(obj, "source-reliability", data.get("source_reliability", ""))
    _oa(obj, "enabled", "true" if enabled else "false")
    _oa(obj, "internal", "true" if data.get("internal") else "")
    return obj


def _apply_admiralty_tag(misp, event_uuid, source_reliability: str):
    """Remove any existing admiralty source-reliability tag and apply the new one."""
    ev = misp.get_event(event_uuid, pythonify=True)
    if not ev or isinstance(ev, dict):
        return
    for tag in list(getattr(ev, "tags", []) or []):
        if getattr(tag, "name", "").startswith("admiralty-scale:source-reliability="):
            try:
                misp.untag(event_uuid, tag.name)
            except Exception:
                pass
    if source_reliability and source_reliability.upper() in _ADMIRALTY_SOURCE_TAGS:
        misp.tag(event_uuid, _ADMIRALTY_SOURCE_TAGS[source_reliability.upper()])


def create_collection_source(data: dict) -> str:
    """Create a manual collection source registry event. Returns the new UUID."""
    misp = _misp()
    name = (data.get("name") or "").strip()
    reliability = (data.get("source_reliability") or "").strip().upper()
    extra_tags = ["tlp:amber"]
    if reliability and reliability in _ADMIRALTY_SOURCE_TAGS:
        extra_tags.append(_ADMIRALTY_SOURCE_TAGS[reliability])
    event = _make_event(
        f"Collection source: {name}",
        extra_tags=extra_tags,
    )
    return _add_record(misp, event, TAG_COLLECTION_SOURCE, _collection_source_obj(data), "collection source")


def update_collection_source(uuid, data: dict):
    """Update a collection source with new field values."""
    misp = _misp()
    ev = _zsazsa_event(uuid, "zsazsa-collection-source", TAG_COLLECTION_SOURCE)
    if ev is None:
        raise ValueError(f"Collection source {uuid} not found")
    old_obj = _get_obj(ev, "zsazsa-collection-source")
    old_enabled = old_obj is None or _obj_attr(old_obj, "enabled") != "false"
    new_enabled = data["enabled"] if "enabled" in data else old_enabled
    _sync_object_attributes(misp, ev, "zsazsa-collection-source",
                            _collection_source_obj(data, enabled=new_enabled), "collection source")
    new_info = f"Collection source: {(data.get('name') or '').strip()}"
    _check(misp.update_event({"Event": {"id": ev.id, "info": new_info}}), "rename the collection source")
    _apply_admiralty_tag(misp, uuid, data.get("source_reliability", ""))


def toggle_collection_source(uuid, enabled: bool):
    """Enable or disable a collection source."""
    misp = _misp()
    ev = _zsazsa_event(uuid, "zsazsa-collection-source", TAG_COLLECTION_SOURCE)
    if ev is None:
        raise ValueError(f"Collection source {uuid} not found")
    old_obj = _get_obj(ev, "zsazsa-collection-source")
    if old_obj is None:
        raise ValueError("Object not found on collection source event")
    data = {
        "name": _obj_attr(old_obj, "name"),
        "owner": _obj_attr(old_obj, "owner"),
        "location": _obj_attr(old_obj, "location"),
        "description": _obj_attr(old_obj, "description"),
        "source_reliability": _obj_attr(old_obj, "source-reliability"),
        "internal": _obj_attr(old_obj, "internal") == "true",
    }
    _sync_object_attributes(misp, ev, "zsazsa-collection-source",
                            _collection_source_obj(data, enabled=enabled), "collection source")


def delete_collection_source(uuid):
    """Delete a collection source registry event from MISP."""
    _delete_record(uuid, "zsazsa-collection-source", TAG_COLLECTION_SOURCE, "collection source")


def imap_source_labels() -> list[str]:
    """Collection sources defined in IMAP mailboxes, as "<mailbox>/<source>".

    These mailboxes feed their events into the scraper MISP. Only enabled
    mailboxes and enabled sources are included.
    """
    labels = []
    for mailbox in getattr(config, "IMAP_SOURCES", []) or []:
        if not mailbox.get("enabled", True):
            continue
        mailbox_name = (mailbox.get("name") or "").strip()
        for source in mailbox.get("sources", []) or []:
            if not source.get("enabled", True):
                continue
            source_name = (source.get("name") or "").strip()
            if not source_name:
                continue
            labels.append(f"{mailbox_name}/{source_name}" if mailbox_name else source_name)
    return labels


def collection_source_groups() -> dict[str, list[str]]:
    """The collection sources a requirement can name, by kind.

    In the order of the sources page: "scraper" when one is configured, the
    enabled MISP servers as "misp", each enabled IMAP mailbox source as
    "<mailbox>/<source>" under "imap", and the enabled manual sources stored in
    MISP as "manual". A name already listed under an earlier kind is left out.
    """
    try:
        manual = [src.name for src in list_collection_sources() if src.enabled and src.name]
    except Exception as exc:
        # The picker still works without them, but silently dropping every
        # manual source when MISP is unreachable looks like they were deleted.
        logger.warning("Could not add the manual collection sources to the list: %s", exc)
        manual = []
    candidates = {
        "scraper": ["misp-scraper"] if scraper_enabled() else [],
        "misp": [(s.get("label") or "").strip()
                 for s in getattr(config, "MISP_SERVERS", []) or [] if s.get("enabled", True)],
        "imap": imap_source_labels(),
        "manual": manual,
    }
    groups, seen = {}, set()
    for kind, names in candidates.items():
        groups[kind] = []
        for name in names:
            if name and name not in seen:
                seen.add(name)
                groups[kind].append(name)
    return groups


# Local tag on every manual collection entry, next to the zsazsa:source tag of
# the source it was entered under.
TAG_MANUAL_ENTRY = 'zsazsa:source-type="manual"'


def create_manual_collection_event(data: dict) -> str:
    """Create a manually-entered collection event on the webapp MISP server.

    Returns the new event UUID. When a step after creating the event fails,
    the event is deleted again before the error is raised, so a failed save
    leaves nothing behind and a retry does not add a second entry.
    """
    misp = _misp()

    tlp = data.get("tlp", "amber")
    info = (data.get("title") or "").strip()
    event = _make_event(
        info,
        extra_tags=[f"tlp:{tlp}"],
    )
    if data.get("date"):
        event.date = data["date"]

    created = misp.add_event(event, pythonify=True)
    if isinstance(created, dict):
        raise RuntimeError(f"MISP error: {created.get('errors') or created}")

    try:
        _fill_manual_collection_event(misp, created, data, info)
    except Exception:
        _delete_unfinished(misp, created.uuid, "manual entry")
        raise
    return created.uuid


def _fill_manual_collection_event(misp, created, data: dict, info: str) -> None:
    """Add the tags, references and reports of a manual entry to its new event."""
    from pymisp import MISPEventReport
    uuid = created.uuid
    slug = source_slug((data.get("source") or "").strip())

    _tag_local(misp, uuid, TAG_MANUAL_ENTRY)
    if slug:
        _tag_local(misp, uuid, f'zsazsa:source="{slug}"')

    reliability = (data.get("source_reliability") or "").strip().upper()
    if reliability in FIA_RELIABILITIES:
        _tag_local(misp, uuid, f'admiralty-scale:source-reliability="{reliability.lower()}"')

    credibility = (data.get("information_credibility") or "").strip()
    if credibility in FIA_CREDIBILITIES:
        _tag_local(misp, uuid, f'admiralty-scale:information-credibility="{credibility}"')

    # A requirement keeps its techniques on its object, so _build_scope_tags
    # leaves them out; a source event has them as galaxy tags.
    techniques = data.get("mitre_attack_techniques") or []
    technique_tags = _galaxy_tag_map(GALAXY_MITRE_ATTACK) if techniques else {}
    for t in _build_scope_tags(data) + [technique_tags[v] for v in techniques if v in technique_tags]:
        try:
            misp.tag(uuid, t)
        except Exception:
            # The scope tags are what matches this entry against a PIR or GIR
            # later, so a lost one is worth knowing about.
            logger.warning("manual entry %s: could not apply scope tag %s", uuid, t)

    try:
        misp.tag(uuid, 'workflow:state="incomplete"', local=True)
    except Exception:
        logger.warning("manual entry %s: could not set its workflow state", uuid)

    # MISP refuses a second link with the same value in one event, so a
    # repeated URL would fail the whole save.
    stored_links = set()

    source_reference = (data.get("source_reference") or "").strip()
    if source_reference:
        stored_links.add(source_reference)
        a = MISPAttribute()
        a.type = "link"
        a.category = "External analysis"
        a.value = source_reference
        a.comment = "Source reference"
        a.to_ids = False
        _check(misp.add_attribute(created.id, a), "add source reference")

    source_provider = (data.get("source_provider") or "").strip()
    if source_provider:
        a = MISPAttribute()
        a.type = "text"
        a.category = "Other"
        a.value = source_provider
        a.comment = "Source provider"
        a.to_ids = False
        _check(misp.add_attribute(created.id, a), "add source provider")

    # "link" rather than "url": these point at the article or advisory this entry
    # was written from, which is a reference and not an indicator. It is also the
    # type every reader of a source event looks for, so a reference stored as
    # "url" never reaches a product's reference list.
    for reference in data.get("references") or []:
        reference = reference.strip()
        if reference in stored_links:
            logger.info("manual entry %s: skipped repeated reference %s", uuid, reference)
            continue
        if reference:
            stored_links.add(reference)
            a = MISPAttribute()
            a.type = "link"
            a.category = "External analysis"
            a.value = reference
            a.comment = "External reference"
            a.to_ids = False
            _check(misp.add_attribute(created.id, a), "add external reference")

    description = (data.get("description") or "").strip()
    if description:
        report = MISPEventReport()
        report.name = info or "Manual entry"
        report.content = description
        report.distribution = 5
        _check(misp.add_event_report(created.id, report), "add manual entry report")

    summary = (data.get("summary") or "").strip()
    if summary:
        add_own_report(misp, created.id, info or "Manual entry", summary)


def add_own_report(misp, event_id, title: str, content: str, distribution: int = 5,
                   prefix: str = AI_SUMMARY_PREFIX) -> str:
    """Add a report zsazsa wrote to an event, named by ``prefix``, which is how
    the collection page and the briefing tell it from the article: an AI
    summary, or with LOOKUP_REPORT_PREFIX an indicator lookup. Returns the
    report's name."""
    from pymisp import MISPEventReport
    report = MISPEventReport()
    report.name = f"{prefix} {title[:80]}"
    report.content = content
    report.distribution = distribution
    _check(misp.add_event_report(event_id, report), f"add {prefix} report")
    return report.name


NEWSLETTER_PENDING_TAG = 'zsazsa:newsletter-status="pending-review"'
# Set when the parser read the mail but found nothing in it, so the review queue
# can say so instead of offering an empty page.
NEWSLETTER_EMPTY_TAG = 'zsazsa:newsletter-parse="no-articles"'
_NEWSLETTER_REPORT_PREFIX = "Newsletter source: "
# Records which parser produced a newsletter, so the review screen can re-parse
# even when the source name differs from the parser name.
_NEWSLETTER_PARSER_TAG_PREFIX = 'zsazsa:newsletter-parser='


def _newsletter_parser(event) -> str:
    """The parser a newsletter event is tagged with, or "" for one archived
    before newsletters were tagged so."""
    for tag in getattr(event, "tags", []) or []:
        name = getattr(tag, "name", "") or ""
        if name.startswith(_NEWSLETTER_PARSER_TAG_PREFIX):
            return name[len(_NEWSLETTER_PARSER_TAG_PREFIX):].strip().strip('"')
    return ""


def _add_scraper_link(misp, event_ref, url: str) -> None:
    """Add a 'pushed to scraper' link attribute to an event (id or uuid)."""
    a = MISPAttribute()
    a.type = "link"
    a.category = "External analysis"
    a.value = url
    a.comment = "Pushed to scraper"
    a.to_ids = False
    _check(misp.add_attribute(event_ref, a), "add scraper link")


def _pushed_urls(urls) -> list:
    """Each article URL once: MISP refuses a second link with the same value,
    and a newsletter can link an article twice."""
    return list(dict.fromkeys(url.strip() for url in urls or [] if (url or "").strip()))


def create_newsletter_event(source: str, raw_email: str, report_title: str = "",
                            tlp: str = "", reliability: str = "", parser: str = "",
                            article_urls: list | None = None,
                            status: str = "processed",
                            parsed_articles: int | None = None) -> str:
    """Archive a newsletter as an event on the webapp MISP server.

    `source` is the collection-source name; it is recorded so the newsletter can
    always be found back, and the pushed article URLs are added as link
    attributes so MISP correlates this event with the scraper events created from
    them. `parser` records which parser produced it, so the review screen can
    re-parse even when the source name differs from the parser name. With
    status="pending-review" the event is tagged for the review queue before its
    articles are pushed. `parsed_articles` is how many articles the parser found,
    used to flag a newsletter that yielded none. Returns the new event UUID.
    """
    from pymisp import MISPEventReport
    misp = _misp()

    title = (report_title or "").strip() or f"{source} newsletter"
    extra_tags = [f"tlp:{tlp}"] if tlp else []
    rel = (reliability or "").strip().upper()
    if rel in _ADMIRALTY_SOURCE_TAGS:
        extra_tags.append(_ADMIRALTY_SOURCE_TAGS[rel])
    event = _make_event(f"[zsazsa:newsletter] {title}", extra_tags=extra_tags)
    created = misp.add_event(event, pythonify=True)
    if isinstance(created, dict):
        raise RuntimeError(f"MISP error: {created.get('errors') or created}")
    uuid = created.uuid

    # Left half-written, the collector would make another on its next run, as
    # it keeps the mail to try again.
    try:
        _tag_local(misp, uuid, 'zsazsa:source-type="newsletter"')
        _tag_local(misp, uuid, f'zsazsa:source="{source_slug(source)}"')
        if parser:
            _tag_local(misp, uuid, f'{_NEWSLETTER_PARSER_TAG_PREFIX}"{parser}"')
        if status == "pending-review":
            _tag_local(misp, uuid, NEWSLETTER_PENDING_TAG)
        if parsed_articles == 0:
            _tag_local(misp, uuid, NEWSLETTER_EMPTY_TAG)

        if raw_email.strip():
            report = MISPEventReport()
            report.name = f"{_NEWSLETTER_REPORT_PREFIX}{source}"
            report.content = raw_email
            report.distribution = 5
            _check(misp.add_event_report(created.id, report), "add newsletter report")

        for url in _pushed_urls(article_urls):
            _add_scraper_link(misp, created.id, url)
    except Exception:
        _delete_unfinished(misp, uuid, "newsletter")
        raise

    return uuid


def list_pending_newsletters() -> list[dict]:
    """Newsletter events archived but awaiting manual review before their articles
    are pushed. Returns lightweight dicts (uuid, info, date, empty, parser), where
    empty says the parser found no articles in the mail and parser names the
    newsletter, or is "" for one archived before newsletters were tagged so."""
    misp = _misp()
    try:
        events = _search_all(misp, tags=[NEWSLETTER_PENDING_TAG],
                             metadata=True, pythonify=True)
        if isinstance(events, dict):
            logger.warning("could not list pending newsletters: %s", events.get("errors") or events)
            return []
    except Exception:
        # An empty queue and an unreachable MISP look the same on the page, and
        # one of them means newsletters are waiting that nobody will see.
        logger.exception("could not list pending newsletters")
        return []
    out = []
    for ev in events or []:
        tags = [getattr(t, "name", "") or "" for t in getattr(ev, "tags", []) or []]
        out.append({"uuid": ev.uuid, "info": getattr(ev, "info", "") or "", "date": str(getattr(ev, "date", "")),
                    "empty": NEWSLETTER_EMPTY_TAG in tags, "parser": _newsletter_parser(ev)})
    out.sort(key=lambda n: n["date"], reverse=True)
    return out


def get_newsletter_for_review(uuid: str) -> dict | None:
    """Return {uuid, feed, parser, raw_email} for an archived newsletter, or None.

    `feed` is the source name (recovered from the report) used when pushing to
    the scraper; `parser` is the parser to re-parse with. Older newsletters
    archived before sources were named have no parser tag, so the feed name
    (which then equalled the parser) is used as the fallback.
    """
    misp = _misp()
    try:
        event = misp.get_event(uuid, pythonify=True)
        if not event or isinstance(event, dict):
            return None
        reports = misp.get_event_reports(event.id, pythonify=True) or []
    except Exception:
        logger.exception("could not read newsletter %s for review", uuid)
        return None
    parser = _newsletter_parser(event)
    for rep in reports:
        name = getattr(rep, "name", "") or ""
        if name.startswith(_NEWSLETTER_REPORT_PREFIX):
            feed = name[len(_NEWSLETTER_REPORT_PREFIX):].strip()
            return {"uuid": uuid, "feed": feed, "parser": parser or feed,
                    "raw_email": getattr(rep, "content", "") or ""}
    return None


def mark_newsletter_pending(uuid: str) -> None:
    """Flag an already-archived newsletter for manual review (e.g. when the
    automatic scraper push found no listener)."""
    _tag_local(_misp(), uuid, NEWSLETTER_PENDING_TAG)


def ignore_newsletter(uuid: str) -> None:
    """Take a newsletter out of the review queue without collecting anything.

    Only the tag goes, so the mail stays archived and is not collected again.
    A refusal raises here, unlike finalize_newsletter, because nothing else has
    happened and the entry would otherwise sit in the queue looking dealt with.
    """
    _check(_misp().untag(uuid, NEWSLETTER_PENDING_TAG), "untag newsletter")


def finalize_newsletter(uuid: str, article_urls: list | None = None) -> None:
    """Clear the pending-review flag and record the pushed article URLs."""
    misp = _misp()
    try:
        misp.untag(uuid, NEWSLETTER_PENDING_TAG)
    except Exception:
        logger.warning("could not clear pending tag on newsletter %s", uuid)
    for url in _pushed_urls(article_urls):
        _add_scraper_link(misp, uuid, url)


_DATA_COLLECTION_SOURCE_TAG_PREFIX = "scraper:data-collection-source:"
_PRIMARY_SOURCE_TAG_PREFIX = "scraper:primary-data-collection-source:"


def scraper_tag_counts() -> tuple[list[dict], list[dict]]:
    """Live event counts on the scraper MISP per feed and per site.

    Read from MISP's tag statistics in a single call, so they reflect the
    actual events with each tag rather than the analyser's processing log. The
    feeds are the ``scraper:data-collection-source`` tags, as
    ``{"source_feed", "tag", "n"}``, the sites the
    ``scraper:primary-data-collection-source`` tags, as ``{"site", "tag", "n"}``,
    each sorted by count. Both are empty if there is no scraper or the instance
    is unreachable.
    """
    if not scraper_enabled():
        return [], []
    try:
        stats = _scraper_misp().tags_statistics()
    except Exception as exc:
        logger.warning("scraper_tag_counts failed: %s", exc)
        return [], []
    tags = stats.get("tags") if isinstance(stats, dict) else None
    if not isinstance(tags, dict):
        return [], []
    feeds, sites = [], []
    for name, count in tags.items():
        try:
            n = int(count)
        except (TypeError, ValueError):
            continue
        # A tag no event has any more is no volume, and the panel scales its
        # bars by the busiest one.
        if n <= 0:
            continue
        if name.startswith(_DATA_COLLECTION_SOURCE_TAG_PREFIX):
            feeds.append({"source_feed": name[len(_DATA_COLLECTION_SOURCE_TAG_PREFIX):], "tag": name, "n": n})
        elif name.startswith(_PRIMARY_SOURCE_TAG_PREFIX):
            sites.append({"site": name[len(_PRIMARY_SOURCE_TAG_PREFIX):], "tag": name, "n": n})
    feeds.sort(key=lambda r: r["n"], reverse=True)
    sites.sort(key=lambda r: r["n"], reverse=True)
    return feeds, sites


_SCRAPER_HTTP_ERROR_TAG_PREFIX = "misp-scraper:HTTP="
SCRAPER_SEEN_SOURCES_DAYS = 30


def scraper_seen_sources(days=SCRAPER_SEEN_SOURCES_DAYS) -> list[dict]:
    """The sites the scraper collected an article from in the last ``days`` days.

    Returns ``[{"source": site, "n": events}, ...]`` sorted by site. An event the
    scraper tagged with an HTTP error is left out, as it got no article there.
    Raises when the scraper MISP cannot be searched in full.
    """
    since = (date.today() - timedelta(days=days)).isoformat()
    # The HTTP error tag can be local, which a key with sync permission only
    # gets when it asks for local tags.
    events = _search_all(_scraper_misp(), strict=True, tags=[config.SCRAPER_MARKER_TAG], date_from=since,
                         metadata=True, pythonify=True, excludeLocalTags=False)
    counts = Counter()
    for event in events:
        tags = [t.name for t in event.tags]
        if any(t.startswith(_SCRAPER_HTTP_ERROR_TAG_PREFIX) for t in tags):
            continue
        for t in tags:
            if t.startswith(_PRIMARY_SOURCE_TAG_PREFIX):
                counts[t[len(_PRIMARY_SOURCE_TAG_PREFIX):]] += 1
    return [{"source": site, "n": n} for site, n in sorted(counts.items(), key=lambda kv: kv[0].lower())]


def _manual_entry_event(uuid):
    """The event of a manual collection entry, or None when ``uuid`` names any
    other event on the webapp MISP."""
    if not _is_event_id(uuid):
        return None
    event = _misp().get_event(uuid, pythonify=True)
    if isinstance(event, dict) or event is None or not _event_has_tag(event, TAG_MANUAL_ENTRY):
        return None
    return event


def add_manual_collection_attachment(event_uuid: str, filename: str, file_bytes: bytes) -> str:
    """Add a file attachment to a manually-entered collection event on the webapp MISP.

    Returns the new attribute UUID.
    """
    import base64
    if _manual_entry_event(event_uuid) is None:
        raise ValueError(f"manual entry {event_uuid} not found")
    misp = _misp()
    attr = MISPAttribute()
    attr.type = "attachment"
    attr.category = "External analysis"
    attr.value = filename
    attr.data = base64.b64encode(file_bytes).decode("utf-8")
    attr.to_ids = False
    result = _check(misp.add_attribute(event_uuid, attr, pythonify=True), "add manual attachment")
    return result.uuid


def get_manual_collection_event(uuid: str):
    """Fetch a manual collection event from the webapp MISP. Returns a plain dict or None."""
    misp = _misp()
    try:
        event = _manual_entry_event(uuid)
    except Exception:
        return None
    if event is None:
        return None
    tags = [t.name for t in getattr(event, "tags", []) or []]
    attrs = []
    for a in getattr(event, "attributes", []) or []:
        attrs.append({
            "uuid": a.uuid,
            "type": a.type,
            "category": getattr(a, "category", "") or "",
            "value": a.value,
            "comment": getattr(a, "comment", "") or "",
        })
    try:
        reports = misp.get_event_reports(event.id, pythonify=True) or []
    except Exception:
        reports = []
    source_provider = next(
        (a["value"] for a in attrs if a.get("comment") == "Source provider"),
        "",
    )
    return {
        "uuid": event.uuid,
        "id": event.id,
        "info": event.info or "",
        "date": str(event.date) if event.date else "",
        "tags": tags,
        "attributes": attrs,
        "source_provider": source_provider,
        "reports": [
            {"name": getattr(r, "name", "") or "Report",
             "content": getattr(r, "content", "") or "",
             "date": report_date(r)}
            for r in reports
        ],
    }


# ── Imported reports ─────────────────────────────────────────────────────────
#
# A long report imported on Data collection is a zsazsa record: the PDF, what
# was read from it (core.report_document) and the manifest of its stories are
# attachments, and its object holds the details. The record is never a
# collection event itself; each story made from it is one, a manual entry
# under the source the report was imported under.
#
# The manifest is a file rather than an attribute: with the context of every
# story it outgrows what MISP keeps in one. Its object names the attachment
# that is current, and a save adds the new file before it drops the old one.

TAG_REPORT_DOCUMENT = 'zsazsa:type="report-document"'
REPORT_DOCUMENT_OBJECT = "zsazsa-report-document"
REPORT_PDF_COMMENT = "zsazsa:report-pdf"
REPORT_READING_COMMENT = "zsazsa:report-reading"
REPORT_MANIFEST_COMMENT = "zsazsa:report-manifest"
# The provider as a local tag, so Data collection can list one provider's
# reports and stories with its tag filter.
PROVIDER_TAG_PREFIX = "zsazsa:provider="
_REPORT_FIELDS = ("title", "provider", "published", "collection_source", "source_reliability", "filename",
                  "sha256", "source_url", "pages", "characters", "structure", "import_state", "stories",
                  "manifest", "version")
_REPORT_NUMBERS = ("pages", "characters", "stories", "version")
_report_write_lock = threading.Lock()


class ReportChanged(RuntimeError):
    """The report was saved by someone else since the caller read it."""


def provider_tag(name: str) -> str:
    return f'{PROVIDER_TAG_PREFIX}"{name.strip().replace(chr(34), chr(39))}"'


def _report_document_obj(data: dict):
    obj = _build_obj(REPORT_DOCUMENT_OBJECT)
    for field in _REPORT_FIELDS:
        _oa(obj, field.replace("_", "-"), data.get(field))
    return obj


def _report_ns(event):
    obj = _get_obj(event, REPORT_DOCUMENT_OBJECT)
    if obj is None:
        return None
    files = {a.comment: a.uuid for a in getattr(event, "attributes", []) or []
             if a.type == "attachment" and not getattr(a, "deleted", False)}
    # An event can have more than one TLP tag; the stories go out under the strictest.
    levels = [t.name for t in getattr(event, "tags", []) or [] if t.name.startswith("tlp:")]
    tlp = strictest_tlp(levels) if levels else ""
    misp_url = (getattr(config, "MISP_WEBAPP_URL", "") or "").rstrip("/")
    return SimpleNamespace(
        uuid=event.uuid, id=event.id, tlp=tlp,
        misp_url=f"{misp_url}/events/view/{event.uuid}",
        pdf=files.get(REPORT_PDF_COMMENT), reading=files.get(REPORT_READING_COMMENT),
        **{field: _obj_attr(obj, field.replace("_", "-")) or "" for field in _REPORT_FIELDS
           if field not in _REPORT_NUMBERS},
        **{field: _obj_int(obj, field, 0) for field in _REPORT_NUMBERS},
    )


def _attach_file(misp, event_uuid, filename, file_bytes, comment, label):
    import base64
    attr = MISPAttribute()
    attr.type = "attachment"
    attr.category = "External analysis"
    attr.value = filename
    attr.data = base64.b64encode(file_bytes).decode("utf-8")
    attr.comment = comment
    attr.to_ids = False
    return _check(misp.add_attribute(event_uuid, attr, pythonify=True), label).uuid


def _attach_manifest(misp, event_uuid, manifest: dict, version: int) -> str:
    """Attach a manifest under a name of its own version: MISP refuses an
    attribute with the value of one the event has, and the new manifest is
    attached before the one it replaces goes."""
    return _attach_file(misp, event_uuid, f"manifest-{version}.json", json.dumps(manifest).encode("utf-8"),
                        REPORT_MANIFEST_COMMENT, "attach the report's manifest")


def create_report_document(data: dict, pdf: bytes, reading: dict, manifest: dict) -> str:
    """Store an imported report with its PDF, what was read from it and the
    manifest of its stories.

    ``data`` holds the _REPORT_FIELDS but the manifest, and the TLP. Returns the
    new event's UUID. When a step after creating the event fails, the event is
    deleted again, so a retry does not find a half-stored copy under the same
    sha256.
    """
    misp = _misp()
    event = _make_event(f"[zsazsa:report] {data['title']}", extra_tags=[f"tlp:{data['tlp']}"])
    if data.get("published"):
        event.date = data["published"]
    created = _check(misp.add_event(event, pythonify=True), "create report document")
    try:
        for tag in (TAG_REPORT_DOCUMENT, provider_tag(data["provider"])):
            _tag_local(misp, created.uuid, tag)
        _attach_file(misp, created.uuid, data["filename"], pdf, REPORT_PDF_COMMENT, "attach the report's PDF")
        _attach_file(misp, created.uuid, "reading.json", json.dumps(reading).encode("utf-8"),
                     REPORT_READING_COMMENT, "attach what was read from the report")
        data = {**data, "manifest": _attach_manifest(misp, created.uuid, manifest, data["version"]),
                "stories": len(manifest.get("stories", []))}
        _check(misp.add_object(created.uuid, _report_document_obj(data), pythonify=True), "add report document object")
    except Exception:
        _delete_unfinished(misp, created.uuid, "report import")
        raise
    return created.uuid


def get_report_document(uuid):
    """An imported report, or None when ``uuid`` names any other event."""
    event = _zsazsa_event(uuid, REPORT_DOCUMENT_OBJECT, TAG_REPORT_DOCUMENT)
    return _report_ns(event) if event is not None else None


def find_report_document(sha256: str):
    """The UUID of the report imported from this very file, or None.

    Raises when MISP cannot say, rather than letting a second copy be made.
    """
    found = _check(_misp().search(controller="events", value=sha256, tags=[TAG_REPORT_DOCUMENT],
                                  pythonify=True), "look for an earlier import")
    for event in found or []:
        ns = _report_ns(event)
        if ns and ns.sha256 == sha256:
            return ns.uuid
    return None


def list_report_documents() -> list:
    """Every imported report, the most recent import first."""
    reports = [ns for ns in map(_report_ns, _tagged_events(TAG_REPORT_DOCUMENT)) if ns]
    return sorted(reports, key=lambda ns: int(ns.id or 0), reverse=True)


def delete_report_document(uuid: str):
    """Delete an imported threat report: its PDF, what was read from it and its
    manifest, never the events of the stories made from it."""
    return _delete_record(uuid, REPORT_DOCUMENT_OBJECT, TAG_REPORT_DOCUMENT, "threat report")


def report_providers(reports) -> list[str]:
    """The providers of these reports, each once, in alphabetical order."""
    names = {}
    for ns in reports:
        if ns.provider:
            names.setdefault(ns.provider.casefold(), ns.provider)
    return [names[k] for k in sorted(names)]


def report_reading(ns) -> dict:
    """What core.report_document read from the report's PDF."""
    return json.loads(fetch_attachment(ns.reading).data.getvalue())


def report_manifest(ns) -> dict:
    """The stories of a report, as the import and the review left them."""
    return json.loads(fetch_attachment(ns.manifest).data.getvalue())


def report_pdf(ns) -> bytes:
    return fetch_attachment(ns.pdf).data.getvalue()


def _locked_report(uuid: str, version: int):
    """The report's event and record, when it is still at ``version``."""
    event = _zsazsa_event(uuid, REPORT_DOCUMENT_OBJECT, TAG_REPORT_DOCUMENT)
    ns = _report_ns(event) if event is not None else None
    if ns is None:
        raise ValueError(f"report {uuid} not found")
    if ns.version != version:
        raise ReportChanged(f"report {uuid} is at version {ns.version}, not {version}")
    return event, ns


def save_report_manifest(uuid: str, manifest: dict, version: int, import_state: str = "") -> int:
    """Store a new manifest of the report's stories over ``version``, and
    return the version it is saved as.

    Raises ReportChanged when the report was saved since, as
    update_report_details does. The new file is attached before the record
    names it and the old one goes, so a failure leaves the manifest that was.
    """
    misp = _misp()
    with _report_write_lock:
        event, ns = _locked_report(uuid, version)
        new_file = _attach_manifest(misp, event.uuid, manifest, ns.version + 1)
        data = {**{field: getattr(ns, field) for field in _REPORT_FIELDS}, "manifest": new_file,
                "stories": len(manifest.get("stories", [])), "version": ns.version + 1}
        if import_state:
            data["import_state"] = import_state
        try:
            _sync_object_attributes(misp, event, REPORT_DOCUMENT_OBJECT, _report_document_obj(data), "report document")
        except Exception:
            _drop_manifest(misp, new_file, uuid)
            raise
        if ns.manifest:
            _drop_manifest(misp, ns.manifest, uuid)
    return data["version"]


def _drop_manifest(misp, attr_uuid: str, report_uuid: str) -> None:
    """Delete a manifest the record does not name, for good: a review and the
    AI save one every few stories, and soft-deleted they would pile up in MISP.
    The record names the current one, so a file left behind is only clutter."""
    result = misp.delete_attribute(attr_uuid, hard=True)
    if isinstance(result, dict) and "errors" in result and not _is_not_found(result):
        logger.warning("threat report %s: could not delete the manifest %s: %s", report_uuid, attr_uuid,
                       result["errors"])


def update_report_details(uuid: str, details: dict, version: int):
    """Change a report's title, provider, publication date or TLP.

    ``version`` is the one the analyst's page was showing. When the report was
    saved since, nothing is written and ReportChanged is raised, so the later
    save cannot undo the earlier one without the analyst seeing it.
    """
    misp = _misp()
    with _report_write_lock:
        event, ns = _locked_report(uuid, version)
        data = {field: getattr(ns, field) for field in _REPORT_FIELDS}
        data.update({k: details[k] for k in ("title", "provider", "published")}, version=ns.version + 1)
        _sync_object_attributes(misp, event, REPORT_DOCUMENT_OBJECT, _report_document_obj(data), "report document")
        _check(misp.update_event({"Event": {"id": event.id, "info": f"[zsazsa:report] {data['title']}",
                                            "date": data["published"] or str(event.date)}}), "rename report document")
        _sync_tlp_tag(misp, event, details["tlp"])
        wanted = provider_tag(data["provider"])
        for tag in getattr(event, "tags", []) or []:
            if tag.name.startswith(PROVIDER_TAG_PREFIX) and tag.name != wanted:
                _check(misp.untag(event.uuid, tag.name), "remove the old provider tag")
        if not _event_has_tag(event, wanted):
            _tag_local(misp, event.uuid, wanted)
    return get_report_document(uuid)


# ── The stories of an imported report ────────────────────────────────────────
#
# Each story is a manual collection entry with the story object, linked to its
# report by extends_uuid for MISP and by the local tag zsazsa:report="<uuid>"
# for zsazsa: the analyser leaves every event with that tag alone
# (analyser/sources.py), Data collection lists a report's stories by it, and
# the threat landscape queue groups them by it. Its kind is a tag too, as the
# queue reads it from the collection cache.

REPORT_STORY_OBJECT = "zsazsa-report-story"
REPORT_TAG_PREFIX = 'zsazsa:report="'
REPORT_KIND_TAG_PREFIX = "zsazsa:report-kind="
_STORY_FIELDS = ("report_uuid", "story_id", "kind", "period", "section", "pages", "blocks", "threat_type",
                 "affected_assets", "impact", "motivation", "mitigation", "evidence")


def report_tag(report_uuid: str) -> str:
    return f'{REPORT_TAG_PREFIX}{report_uuid}"'


def report_of(tag_names) -> str:
    """The UUID of the report an event is a story of, or ""."""
    return next((t[len(REPORT_TAG_PREFIX):-1] for t in tag_names if t.startswith(REPORT_TAG_PREFIX)), "")


def story_kind(tag_names) -> str:
    return next((t[len(REPORT_KIND_TAG_PREFIX):].strip('"') for t in tag_names
                 if t.startswith(REPORT_KIND_TAG_PREFIX)), "")


def story_event_uuid(report_uuid: str, story_id: str) -> str:
    """The UUID a story's event is made with. The same for every try, so a
    retry finds the event an earlier one made instead of making a second."""
    return str(uuid5(UUID(report_uuid), story_id))


def _context_values(context: dict, key: str) -> list:
    return [v["value"] for v in context.get(key) or [] if v.get("value")]


def _context_text(context: dict, key: str) -> str:
    return (context.get(key) or {}).get("text") or ""


def _story_values(report, story: dict) -> dict:
    """The story object's fields, by their names in _STORY_FIELDS."""
    context = story.get("context") or {}
    first, last = story["pages"]
    return {
        "report_uuid": report.uuid, "story_id": story["id"], "kind": story["kind"],
        "period": context.get("period"), "section": " › ".join(story.get("path") or []),
        "pages": str(first) if first == last else f"{first}-{last}",
        "blocks": f"{story['start']}-{story['end'] - 1}",
        "threat_type": (context.get("threat_type") or {}).get("value"),
        **{key: _context_text(context, key) for key in ("affected_assets", "impact", "motivation", "mitigation")},
        "evidence": json.dumps(context) if context else "",
    }


def _report_story_obj(values: dict):
    obj = _build_obj(REPORT_STORY_OBJECT)
    for field in _STORY_FIELDS:
        _oa(obj, field.replace("_", "-"), values.get(field))
    return obj


def create_report_story(report, story: dict, text: str) -> tuple[str, bool]:
    """Make the collection event of one story of a report.

    Returns its UUID, and whether it was made now: an event an earlier try
    made is left as it is. One that cannot be made whole is deleted again.
    """
    misp = _misp()
    uuid = story_event_uuid(report.uuid, story["id"])
    existing = misp.get_event(uuid, pythonify=True)
    if not isinstance(existing, dict):
        return uuid, False
    if not _is_not_found(existing):
        _check(existing, "look for the story's event")
    context = story.get("context") or {}
    data = {
        "source": report.collection_source, "title": story["title"], "tlp": report.tlp or "amber",
        "source_reference": report.source_url, "source_provider": report.provider,
        "source_reliability": report.source_reliability, "summary": context.get("summary") or "",
        "description": text,
        **{key: _context_values(context, key) for key in ("geographic_scope", "sectors", "threat_actors")},
        "mitre_attack_techniques": _context_values(context, "techniques"),
    }
    event = _make_event(story["title"], extra_tags=[f"tlp:{data['tlp']}"])
    event.uuid = uuid
    event.extends_uuid = report.uuid
    if report.published:
        event.date = report.published
    created = _check(misp.add_event(event, pythonify=True), "create a story's event")
    try:
        # The report's tag before the manual entry's, which is what the
        # analyser looks for: it must never find a story without it.
        for tag in (report_tag(report.uuid), f'{REPORT_KIND_TAG_PREFIX}"{story["kind"]}"', provider_tag(report.provider)):
            _tag_local(misp, created.uuid, tag)
        _fill_manual_collection_event(misp, created, data, story["title"])
        _check(misp.add_object(created.uuid, _report_story_obj(_story_values(report, story)), pythonify=True),
               "add story object")
    except Exception:
        _delete_unfinished(misp, created.uuid, "story")
        raise
    return uuid, True


def report_story_details(event_uuid: str) -> dict:
    """The fields of a story's object, by their names in _STORY_FIELDS, or {}
    when the event is no story. For a threat landscape entry made from it."""
    event = _manual_entry_event(event_uuid)
    obj = _get_obj(event, REPORT_STORY_OBJECT) if event is not None else None
    if obj is None:
        return {}
    return {field: _obj_attr(obj, field.replace("_", "-")) or "" for field in _STORY_FIELDS}


def _join_lines(items):
    return "\n".join(items or [])


def _fia_obj(data):
    obj = _build_obj("zsazsa-flash-intel")
    _oa(obj, "fia-id", data.get("fia_id"))
    _oa(obj, "title", data.get("title"))
    _oa(obj, "audience", data.get("audience"))
    _oa(obj, "tlp", data.get("tlp", "amber"))
    _oa(obj, "summary", data.get("summary"))
    _oa(obj, "action-required", data.get("action_required"))
    _oa(obj, "what-happened", _join_lines(data.get("what_happened")))
    _oa(obj, "source-description", data.get("source_description"))
    _oa(obj, "source-reliability", data.get("source_reliability"))
    _oa(obj, "information-credibility", data.get("information_credibility"))
    _oa(obj, "likely-impact", data.get("likely_impact"))
    _oa(obj, "affected-assets", data.get("affected_assets"))
    _oa_json(obj, "actor-types", data.get("actor_types", []))
    _oa(obj, "actor-context", data.get("actor_context"))
    _oa(obj, "write-up", data.get("write_up"))
    _oa_json(obj, "mitre-attack-techniques", data.get("mitre_attack_techniques", []))
    _oa_json(obj, "geographic-scope", data.get("geographic_scope", []))
    _oa_json(obj, "sectors", data.get("sectors", []))
    _oa_json(obj, "threat-actors", data.get("threat_actors", []))
    _oa_json(obj, "threat-types", data.get("threat_types", []))
    _oa_json(obj, "technology", data.get("technology", []))
    _oa_json(obj, "vendor", data.get("vendor", []))
    _oa_json(obj, "incident", data.get("incident", []))
    _oa_json(obj, "campaign", data.get("campaign", []))
    _oa(obj, "actions-immediate", _join_lines(data.get("actions_immediate")))
    _oa(obj, "actions-near-term", _join_lines(data.get("actions_near_term")))
    _oa(obj, "mitre-techniques", _join_lines(data.get("mitre_techniques")))
    _oa(obj, "hunting-hypotheses", _join_lines(data.get("hunting_hypotheses")))
    _oa(obj, "detection-rules", _join_lines(data.get("detection_rules")))
    _oa(obj, "external-references", _join_lines(data.get("external_references")))
    _oa(obj, "intelligence-gaps", data.get("intelligence_gaps"))
    _oa(obj, "feedback-deadline", data.get("feedback_deadline"))
    _oa(obj, "author", data.get("author"))
    _oa(obj, "review-state", data.get("review_state", FIA_REVIEW_DRAFT))
    _oa(obj, "rejection-reason", data.get("rejection_reason"))
    src_uuids, src_hints = _normalise_source_uuids_and_hints(
        data.get("source_event_uuids"),
        data.get("source_event_uuid"),
        data.get("source_event_hints"),
    )
    _oa_json(obj, "source-event-uuid", src_uuids)
    _oa_json(obj, "source-event-hints", src_hints)
    _oa_json(obj, "context-tags", data.get("context_tags", []))
    _oa(obj, "linked-pir-uuid", data.get("linked_pir_uuid"))
    _oa_json(obj, "linked-requirement-uuids", data.get("linked_requirement_uuids", []))
    _oa(obj, "analyser-reason", data.get("analyser_reason"))
    _oa(obj, "creator", data.get("creator"))
    _oa(obj, "approved-by", data.get("approved_by"))
    return obj


def _fia_ns(event):
    uuid = event.uuid
    obj = _get_obj(event, "zsazsa-flash-intel")

    def g(rel):
        return _obj_attr(obj, rel) or ""

    review_state = g("review-state") or FIA_REVIEW_DRAFT
    source_event_uuids = _parse_source_uuid_blob(g("source-event-uuid"))
    try:
        _src_hints_parsed = json.loads(g("source-event-hints") or "{}")
    except Exception:
        _src_hints_parsed = {}
    source_event_hints = _clean_source_hints(_src_hints_parsed, source_event_uuids)
    # An alert the analyser filed while MISP refused its object has its title
    # only in the event info, and the id its report was named after.
    if obj is None:
        fia_id = _fia_id_from_event_id(event.id)
        title = (event.info or "").removeprefix("[zsazsa:fia] ")
    else:
        fia_id, title = g("fia-id"), g("title")

    return SimpleNamespace(
        id=uuid,
        uuid=uuid,
        misp_url=f"{config.MISP_WEBAPP_URL}/events/view/{uuid}",
        history_url=f"{config.MISP_WEBAPP_URL}/audit_logs/eventIndex/{uuid}",
        fia_id=fia_id,
        title=title,
        audience=", ".join(_audience_roles(g("audience"))),
        tlp=g("tlp") or "amber",
        summary=g("summary"),
        action_required=g("action-required"),
        what_happened=g("what-happened").splitlines(),
        source_description=g("source-description"),
        source_reliability=g("source-reliability"),
        information_credibility=g("information-credibility"),
        likely_impact=g("likely-impact"),
        affected_assets=g("affected-assets"),
        actor_types=_json_list(g("actor-types")),
        actor_context=g("actor-context"),
        write_up=g("write-up"),
        mitre_attack_techniques=_json_list(g("mitre-attack-techniques")),
        geographic_scope=_json_list(g("geographic-scope")),
        sectors=_json_list(g("sectors")),
        threat_actors=_json_list(g("threat-actors")),
        threat_types=_json_list(g("threat-types")),
        technology=_json_list(g("technology")),
        vendor=_json_list(g("vendor")),
        incident=_json_list(g("incident")),
        campaign=_json_list(g("campaign")),
        actions_immediate=g("actions-immediate").splitlines(),
        actions_near_term=g("actions-near-term").splitlines(),
        mitre_techniques=g("mitre-techniques").splitlines(),
        hunting_hypotheses=g("hunting-hypotheses").splitlines(),
        detection_rules=g("detection-rules").splitlines(),
        external_references=g("external-references").splitlines(),
        intelligence_gaps=g("intelligence-gaps"),
        feedback_deadline=_parse_date(g("feedback-deadline")),
        author=g("author"),
        review_state=review_state,
        rejection_reason=g("rejection-reason"),
        source_event_uuids=source_event_uuids,
        source_event_hints=source_event_hints,
        source_event_uuid=source_event_uuids[0] if source_event_uuids else "",
        context_tags=_json_list(g("context-tags")),
        linked_pir_uuid=g("linked-pir-uuid"),
        # Every PIR and GIR the analyser found the alert answers. An alert from
        # before the list, or one an analyst made, has its one PIR.
        linked_requirement_uuids=(_json_list(g("linked-requirement-uuids"))
                                  or ([g("linked-pir-uuid")] if g("linked-pir-uuid") else [])),
        analyser_reason=g("analyser-reason"),
        creator=g("creator"),
        approved_by=g("approved-by"),
        attachments=_fia_attachments(event),
        published=bool(getattr(event, "published", False)),
        published_at=_published_at(event),
        created_at=_parse_dt(event.date.isoformat() if event.date else None),
    )


def _fia_id_from_event_id(event_id):
    return f"FIA-{int(event_id):05d}"


def _source_server_url_map():
    """Map a source-event server id to its MISP web URL, from config (no network).

    A server with no URL is left out rather than mapped to an empty string, so
    the caller falls back to the webapp MISP and still builds a usable link.
    That is where an old product's scraper source events end up once the
    scraper is gone.
    """
    mapping = {}
    if config.MISP_URL:
        mapping["scraper"] = config.MISP_URL
    if config.MISP_WEBAPP_URL:
        mapping["webapp"] = config.MISP_WEBAPP_URL
    for server in getattr(config, "MISP_SERVERS", []) or []:
        sid = server.get("id") or server.get("label") or ""
        if sid and server.get("url"):
            mapping[sid] = server["url"].rstrip("/")
    return mapping


def source_event_urls(uuids, hints=None):
    """Build MISP event URLs that point at the server each event came from.

    `hints` maps a source-event UUID to the server id it was collected from, so
    events pulled from another MISP server link back to that server rather than
    the local web instance.
    """
    hints = hints or {}
    url_map = _source_server_url_map()
    urls = []
    for uid in uuids or []:
        if not uid:
            continue
        base = url_map.get(hints.get(uid, ""), config.MISP_WEBAPP_URL).rstrip("/")
        urls.append(f"{base}/events/view/{uid}")
    return urls


def event_link_attributes(event) -> list:
    """Return the link-typed attribute values of an event from fetch_source_events().

    A source event usually has the article, advisory or vendor bulletin it
    was built from as a link attribute, which is a reference in its own right.
    """
    return [
        a["value"] for a in (event.get("attributes") or [])
        if a.get("type") == "link" and a.get("value")
    ]


def source_event_link_urls(uuids, hints=None):
    """Return the link attributes of the given source events, deduplicated.

    Fetches the events from MISP; unreachable ones are skipped rather than
    failing the caller's render.
    """
    if not uuids:
        return []
    try:
        events = fetch_source_events(list(uuids), dict(hints or {}), strict_source=bool(hints))
    except Exception as exc:
        logger.warning("Could not fetch source events for link references: %s", exc)
        return []
    links = [link for ev in events for link in event_link_attributes(ev)]
    return list(dict.fromkeys(links))


FIA_ASSESSMENT_FIELDS = [
    ("likely_impact", "Likely impact"),
    ("affected_assets", "Affected assets"),
    ("actor_types", "Threat actor types"),
]


def fia_assessment_rows(fia):
    """Return the (label, value) pairs of "Why it matters" that were filled in.

    An assessment left blank says nothing, so it is dropped rather than shown
    as "unspecified". The alert page, the review queue, the PDF and the markdown
    every notification is built from all show the same three, so they decide
    what to leave out here rather than each repeating the rule. The threat actor
    context is Markdown, so each of them shows it as a block of its own.
    """
    rows = []
    for field, label in FIA_ASSESSMENT_FIELDS:
        value = getattr(fia, field, "") or ""
        if isinstance(value, list):
            value = ", ".join(value)
        if value:
            rows.append((label, value))
    return rows


def render_fia_markdown(fia, fia_id=None, include_source_links=False, preview_url: str = ""):
    """Render an FIA namespace into the markdown report content.

    By default this is deterministic and uses only fields already present on the
    FIA namespace. include_source_links adds the source events' link attributes
    to the references, at the cost of reading them from MISP, which is worth it
    on the notification paths but not when re-writing the stored report.
    preview_url goes the same way: set on delivery so a recipient has a way back
    into zsazsa, left empty for the copy stored on the event.
    """
    fid = fia_id or fia.fia_id or "FIA-#####"
    date_str = (fia.created_at or datetime.now(timezone.utc)).strftime("%Y-%m-%d %H:%M UTC")

    def bullets(items):
        return "\n".join(f"- {ln}" for ln in items) if items else "- (none recorded)"

    source_uuids = getattr(fia, "source_event_uuids", []) or []
    source_hints = getattr(fia, "source_event_hints", {}) or {}
    source_refs = source_event_urls(source_uuids, source_hints)
    source_links = source_event_link_urls(source_uuids, source_hints) if include_source_links else []

    # The threat actor context and the write-up are markdown the analyst wrote,
    # and follow the bullets they expand on. With none of them, the section has
    # nothing to say and is dropped. Their headings go under its own.
    why_it_matters = [f"- **{label}:** {value}" for label, value in fia_assessment_rows(fia)]
    actor_context = (fia.actor_context or "").strip()
    if actor_context:
        why_it_matters += ["", "**Threat actor context:**", "", nest_headings(actor_context)]
    write_up = (fia.write_up or "").strip()
    if write_up:
        if why_it_matters:
            why_it_matters.append("")
        why_it_matters.append(nest_headings(write_up))
    why_it_matters_section = (
        ["## Why it matters", "", *why_it_matters, "", "---", ""] if why_it_matters else []
    )

    parts = [
        f"# Flash intel alert: {fia.title or '(untitled)'}",
        "",
        f"**ID:** {fid}",
        f"**Classification:** tlp:{fia.tlp}",
        f"**Date:** {date_str}",
        f"**Author:** {fia.author or 'unknown'}",
        f"**Audience:** {fia.audience or 'unspecified'}",
        "",
        "---",
        "",
        "## Summary",
        "",
        nest_headings(fia.summary) or "_No summary provided._",
        "",
        f"**Action required:** {fia.action_required or '_To be defined._'}",
        "",
        "---",
        "",
        "## What happened",
        "",
        nest_headings(markdown_list(fia.what_happened)) or "_None recorded._",
        "",
        f"**Source:** {fia.source_description or 'unspecified'}",
        f"**Source reliability:** {fia.source_reliability or 'F'}",
        f"**Information credibility:** {fia.information_credibility or '6'}",
        "",
        "---",
        "",
        *why_it_matters_section,
        "## Scope",
        "",
        *([f"- **Geographic scope:** {', '.join(fia.geographic_scope)}"] if fia.geographic_scope else []),
        *([f"- **Sector:** {', '.join(fia.sectors)}"] if fia.sectors else []),
        *([f"- **Threat actor:** {', '.join(fia.threat_actors)}"] if fia.threat_actors else []),
        *([f"- **Techniques:** {', '.join(mitre_technique_labels(getattr(fia, 'mitre_attack_techniques', [])))}"] if getattr(fia, 'mitre_attack_techniques', []) else []),
        *([f"- **Threat types:** {', '.join(getattr(fia, 'threat_types', []) or [])}"] if getattr(fia, 'threat_types', []) else []),
        *([f"- **Technology:** {', '.join(getattr(fia, 'technology', []) or [])}"] if getattr(fia, 'technology', []) else []),
        *([f"- **Vendor:** {', '.join(getattr(fia, 'vendor', []) or [])}"] if getattr(fia, 'vendor', []) else []),
        *([f"- **Incident:** {', '.join(getattr(fia, 'incident', []) or [])}"] if getattr(fia, 'incident', []) else []),
        *([f"- **Campaign:** {', '.join(getattr(fia, 'campaign', []) or [])}"] if getattr(fia, 'campaign', []) else []),
        *(['_(No scope data recorded.)_'] if not any([
            fia.geographic_scope, fia.sectors, fia.threat_actors,
            getattr(fia, 'mitre_attack_techniques', []),
            getattr(fia, 'threat_types', []), getattr(fia, 'technology', []),
            getattr(fia, 'vendor', []), getattr(fia, 'incident', []), getattr(fia, 'campaign', []),
        ]) else []),
        "",
        "---",
        "",
        "## Recommended actions",
        "",
        "### Immediate (0-24 hours)",
        "",
        bullets(fia.actions_immediate),
        "",
        "### Near-term (1-7 days)",
        "",
        bullets(fia.actions_near_term),
        "",
        "---",
        "",
        "## Detection guidance",
        "",
        "**Techniques:**",
        "",
        bullets(mitre_technique_labels(fia.mitre_techniques)),
        "",
        "**Hunting hypotheses:**",
        "",
        bullets(fia.hunting_hypotheses),
        "",
        "**Detection rules:**",
        "",
        bullets(fia.detection_rules),
        "",
        "---",
        "",
        "## References",
        "",
        bullets(list(dict.fromkeys((fia.external_references or []) + source_links + source_refs))),
    ]
    attachments = getattr(fia, "attachments", []) or []
    if attachments:
        parts.extend([
            "", "---", "", "## Attachments", "",
            *[f"- {a.filename} ({a.content_type or 'unknown type'}, {human_size(a.size)})"
              for a in attachments],
        ])
    intelligence_gaps = (getattr(fia, "intelligence_gaps", "") or "").strip()
    if intelligence_gaps:
        parts.extend(["", "---", "", "## Intelligence gaps", "", nest_headings(intelligence_gaps)])
    if fia.feedback_deadline:
        parts.extend([
            "",
            "---",
            "",
            "## Feedback requested",
            "",
            f"Please report findings to the CTI team by {fia.feedback_deadline.isoformat()}.",
        ])
    if preview_url:
        # No rule before it, unlike the request: the Mattermost sender adds its
        # own "Open in MISP" under a rule, and two in a row read as a mistake.
        parts.extend(["", f"[Open alert]({preview_url})"])
    return "\n".join(parts)


def _product_reports(event, prefix):
    """A product's rendered reports on its event, named after its id ("FIA-",
    "VEA-", "DER-")."""
    return [r for r in getattr(event, "event_reports", []) or []
            if not getattr(r, "deleted", False) and (getattr(r, "name", "") or "").startswith(prefix)]


def _write_product_report(misp, event_uuid, product_id, content, stored=()):
    """Write a product's rendered report over the ``stored`` ones, editing the
    one with its name in place, so a refused write leaves the old one there."""
    from pymisp import MISPEventReport
    er = MISPEventReport()
    er.name = product_id
    er.content = content
    er.distribution = 0
    _replace_reports(misp, event_uuid, stored, [er], "report")


def list_fias(review_state=None, strict=False):
    events = _tagged_events(config.TAG_FLASH_INTEL, strict)
    result = [_fia_ns(e) for e in events]
    if review_state:
        result = [f for f in result if f.review_state == review_state]
    result.sort(key=lambda f: f.fia_id, reverse=True)
    return result


# These four decide what the analyser makes, so a MISP that cannot be read in
# full raises: read as no products, an event would get a second alert.
def flash_intel_source_uuids() -> set:
    """The events a flash intel alert was made from, every alert counted,
    rejected ones too, whether the analyser or an analyst made it."""
    return {uuid for fia in list_fias(strict=True) for uuid in fia.source_event_uuids}


def vea_source_uuids() -> set:
    """The events a vulnerability advisory was made from, every advisory
    counted, rejected ones too, whether the analyser or an analyst made it."""
    return {uuid for vea in list_veas(strict=True) for uuid in vea.source_event_uuids}


def briefing_source_uuids() -> set:
    """The events a daily briefing has a story from, every briefing counted,
    rejected ones too."""
    return {uuid for briefing in list_briefings(strict=True) for uuid in _briefing_sources(briefing.stories)}


def briefing_also_seen_uuids() -> set:
    """The events a daily briefing lists under Also seen, left out over its cap
    of stories, every briefing counted."""
    return {seen.get("source_event_uuid") for briefing in list_briefings(strict=True)
            for seen in briefing.also_seen}


def get_fia(uuid):
    event = _zsazsa_event(uuid, "zsazsa-flash-intel", config.TAG_FLASH_INTEL)
    return None if event is None else _fia_ns(event)


def create_fia(data, creator=""):
    """Create a Flash Intel Alert as a MISP event.

    Returns (uuid, fia_id). The FIA id is derived from the MISP event id so
    it is unique without a separate counter. ``creator`` names who made it
    when that is not the user of the request, as for the analyser.
    """
    misp = _misp()
    title = (data.get("title") or "").strip() or "Untitled"
    info = f"[zsazsa:fia] {title}"
    data.setdefault("review_state", FIA_REVIEW_DRAFT)
    extra = [f'tlp:{data.get("tlp", "amber")}', f'workflow:state="{_WORKFLOW_STATES[data["review_state"]]}"']
    if data.get("source_reliability"):
        extra.append(f'admiralty-scale:source-reliability="{data["source_reliability"].lower()}"')
    if data.get("information_credibility"):
        extra.append(f'admiralty-scale:information-credibility="{data["information_credibility"]}"')

    event = _make_event(info, extra_tags=extra)
    src_uuids, src_hints = _normalise_source_uuids_and_hints(
        data.get("source_event_uuids") or [],
        data.get("source_event_uuid"),
        data.get("source_event_hints"),
    )
    if src_uuids:
        event.extends_uuid = src_uuids[0]

    result = _add_event(misp, event, [config.TAG_FLASH_INTEL], "FIA")
    uuid = _event_uuid(result)

    fia_id = _fia_id_from_event_id(result.id)
    data["fia_id"] = fia_id
    data["creator"] = creator or misp_session.current_user_email()
    if data["review_state"] == FIA_REVIEW_APPROVED:
        data["approved_by"] = creator or misp_session.current_user_email()
    try:
        _check(misp.add_object(_event_ref(result), _fia_obj(data)), "add FIA object")
        fia = _fia_ns(_check(misp.get_event(uuid, pythonify=True), "read the new FIA"))
        _write_product_report(misp, uuid, fia_id, render_fia_markdown(fia, fia_id))
    except Exception:
        _delete_unfinished(misp, uuid, "FIA")
        raise
    for src_uuid in src_uuids:
        _tag_scraper_event_as_product_source(
            src_uuid, "flash-intel", source_id=src_hints.get(src_uuid, ""))
    return uuid, fia_id


def update_fia(uuid, data, approver=""):
    """Update the FIA object on the event and re-render the report."""
    misp = _misp()
    event = _zsazsa_event(uuid, "zsazsa-flash-intel", config.TAG_FLASH_INTEL)
    if event is None:
        raise RuntimeError(f"FIA event {uuid} not found")
    before = _sources_of(_fia_ns(event))

    old = _get_obj(event, "zsazsa-flash-intel")
    fia_id = (data.get("fia_id") or (_obj_attr(old, "fia-id") if old else None)
              or _fia_id_from_event_id(event.id))
    data["fia_id"] = fia_id
    old_review_state = _obj_attr(old, "review-state") if old else None
    new_review_state = data.get("review_state", FIA_REVIEW_DRAFT)
    if new_review_state == FIA_REVIEW_APPROVED and old_review_state != FIA_REVIEW_APPROVED:
        data["approved_by"] = approver or misp_session.current_user_email()
    else:
        data.setdefault("approved_by", _obj_attr(old, "approved-by") or "")
    if old:
        data["creator"] = _obj_attr(old, "creator") or ""
        # Only the analyser sets these, when it makes the draft.
        data["analyser_reason"] = _obj_attr(old, "analyser-reason") or ""
        data["linked_requirement_uuids"] = _json_list(_obj_attr(old, "linked-requirement-uuids"))
    obj = _fia_obj(data)
    _sync_object_attributes(misp, event, "zsazsa-flash-intel", obj, "FIA")

    title = (data.get("title") or "").strip() or "Untitled"
    _check(misp.update_event({"Event": {"id": event.id, "info": f"[zsazsa:fia] {title}"}}), "rename the FIA")

    _sync_tlp_tag(misp, event, _obj_attr(obj, "tlp"))
    tagger.set_workflow_state(misp, event, _WORKFLOW_STATES[new_review_state])
    for tag in list(getattr(event, "tags", []) or []):
        if tag.name.startswith("admiralty-scale:"):
            try:
                misp.untag(event.uuid, tag.name)
            except Exception as exc:
                logger.warning("untag %s from %s failed: %s", tag.name, event.uuid, exc)
    if data.get("source_reliability"):
        try:
            misp.tag(event.uuid, f'admiralty-scale:source-reliability="{data["source_reliability"].lower()}"')
        except Exception as exc:
            logger.warning("tag admiralty source-reliability on %s failed: %s", event.uuid, exc)
    if data.get("information_credibility"):
        try:
            misp.tag(event.uuid, f'admiralty-scale:information-credibility="{data["information_credibility"]}"')
        except Exception as exc:
            logger.warning("tag admiralty information-credibility on %s failed: %s", event.uuid, exc)

    # Re-render report
    refreshed = _check(misp.get_event(uuid, pythonify=True), "read the changed FIA back")
    fia = _fia_ns(refreshed)
    _write_product_report(misp, uuid, fia_id, render_fia_markdown(fia, fia_id), _product_reports(refreshed, "FIA-"))
    _retag_product_sources("flash-intel", before, _sources_of(fia), flash_intel_source_uuids)
    return uuid, fia_id


def set_fia_review_state(uuid, state, reason=None, approver=""):
    """Update the FIA's review-state attribute and the workflow:state tag."""
    if state not in FIA_REVIEW_STATES:
        raise ValueError(f"invalid review state: {state}")
    event = _zsazsa_event(uuid, "zsazsa-flash-intel", config.TAG_FLASH_INTEL)
    if event is None:
        raise RuntimeError(f"FIA event {uuid} not found")
    fia = _fia_ns(event)
    payload = {
        "fia_id": fia.fia_id,
        "title": fia.title,
        "audience": fia.audience,
        "tlp": fia.tlp,
        "summary": fia.summary,
        "action_required": fia.action_required,
        "what_happened": fia.what_happened,
        "source_description": fia.source_description,
        "source_reliability": fia.source_reliability,
        "information_credibility": fia.information_credibility,
        "likely_impact": fia.likely_impact,
        "affected_assets": fia.affected_assets,
        "actor_types": list(getattr(fia, "actor_types", []) or []),
        "actor_context": fia.actor_context,
        "write_up": fia.write_up,
        "mitre_attack_techniques": list(getattr(fia, "mitre_attack_techniques", []) or []),
        "actions_immediate": fia.actions_immediate,
        "actions_near_term": fia.actions_near_term,
        "mitre_techniques": fia.mitre_techniques,
        "hunting_hypotheses": fia.hunting_hypotheses,
        "detection_rules": fia.detection_rules,
        "external_references": fia.external_references,
        "intelligence_gaps": fia.intelligence_gaps,
        "feedback_deadline": fia.feedback_deadline.isoformat() if fia.feedback_deadline else "",
        "author": fia.author,
        "source_event_uuids": list(getattr(fia, "source_event_uuids", []) or []),
        "source_event_hints": dict(getattr(fia, "source_event_hints", {}) or {}),
        "linked_pir_uuid": getattr(fia, "linked_pir_uuid", "") or "",
        "context_tags": list(getattr(fia, "context_tags", []) or []),
        "geographic_scope": list(getattr(fia, "geographic_scope", []) or []),
        "sectors": list(getattr(fia, "sectors", []) or []),
        "threat_actors": list(getattr(fia, "threat_actors", []) or []),
        "threat_types": list(getattr(fia, "threat_types", []) or []),
        "technology": list(getattr(fia, "technology", []) or []),
        "vendor": list(getattr(fia, "vendor", []) or []),
        "incident": list(getattr(fia, "incident", []) or []),
        "campaign": list(getattr(fia, "campaign", []) or []),
        "review_state": state,
        "rejection_reason": reason or fia.rejection_reason,
    }
    update_fia(uuid, payload, approver=approver)


def publish_fia(uuid, approver=""):
    """Mark the FIA approved, set workflow=complete, publish the MISP event.
    False when MISP refused to publish it. ``approver`` names who approved it
    when that is not the user of the request, as for the analyser."""
    set_fia_review_state(uuid, FIA_REVIEW_APPROVED, approver=approver)
    return publish_event(_misp(), uuid, f"FIA {uuid}")


def reject_fia(uuid, reason=""):
    set_fia_review_state(uuid, FIA_REVIEW_REJECTED, reason=reason)


def delete_fia(uuid, expected_state=None):
    fia = _fia_ns(_delete_record(
        uuid, "zsazsa-flash-intel", config.TAG_FLASH_INTEL, "FIA", expected_state=expected_state))
    # A rejected alert was turned down: read again, its story would come back.
    _retag_product_sources("flash-intel", _sources_of(fia), {}, flash_intel_source_uuids,
                           read_again="" if fia.review_state == FIA_REVIEW_REJECTED else "flash-intel")


# ── Flash intel attachments ──────────────────────────────────────────────────
#
# The file itself is a MISP attachment attribute, as on an RFI. What MISP does
# not give back on an event fetch is how large the file is or what type it is,
# and the notifications have to name both without downloading every attachment
# first, so they are recorded in the comment when the file is stored:
#
#     zsazsa:fia-attachment|application/pdf|20841

FIA_ATTACHMENT_COMMENT = "zsazsa:fia-attachment"


def _fia_attachment_comment(content_type: str, size: int) -> str:
    return f"{FIA_ATTACHMENT_COMMENT}|{content_type or 'application/octet-stream'}|{int(size)}"


def _parse_fia_attachment_comment(comment: str) -> tuple[str, int]:
    """Return (content_type, size) from an attachment comment, tolerating older ones."""
    parts = (comment or "").split("|")
    content_type = parts[1].strip() if len(parts) > 1 else ""
    try:
        size = int(parts[2]) if len(parts) > 2 else 0
    except ValueError:
        size = 0
    return content_type, size


def _fia_attachments(event) -> list:
    attachments = []
    for a in (getattr(event, "attributes", []) or []):
        comment = getattr(a, "comment", "") or ""
        if not comment.startswith(FIA_ATTACHMENT_COMMENT) or getattr(a, "deleted", False):
            continue
        content_type, size = _parse_fia_attachment_comment(comment)
        attachments.append(SimpleNamespace(uuid=a.uuid, filename=a.value,
                                           content_type=content_type, size=size))
    return attachments


def add_fia_attachment(event_uuid, filename, file_bytes, content_type=""):
    """Attach a file to a flash intel alert. Returns the new attribute UUID."""
    import base64
    misp = _misp()
    attr = MISPAttribute()
    attr.type = "attachment"
    attr.category = "External analysis"
    attr.value = filename
    attr.data = base64.b64encode(file_bytes).decode("utf-8")
    attr.comment = _fia_attachment_comment(content_type, len(file_bytes))
    attr.to_ids = False
    result = _check(misp.add_attribute(event_uuid, attr, pythonify=True), "add FIA attachment")
    return result.uuid


def delete_fia_attachment(attr_uuid):
    misp = _misp()
    _delete_attribute(misp, attr_uuid, "delete FIA attachment")


def get_fia_attachment_content(attr_uuid):
    """Return (bytes, filename, content_type) for one flash intel attachment."""
    attr = fetch_attachment(attr_uuid)
    content_type, _size = _parse_fia_attachment_comment(attr.comment or "")
    return attr.data.getvalue(), attr.value, content_type


def fia_attachment_files(attachments) -> list[tuple]:
    """Download a flash intel alert's attachments as e-mail attachment tuples.

    Takes the attachment list off an FIA namespace and returns
    [(filename, bytes, maintype, subtype)], the shape notifier.email expects. An
    attachment that cannot be downloaded is left out rather than failing the
    delivery: the alert itself still has to go.
    """
    files = []
    for att in attachments or []:
        try:
            content, filename, content_type = get_fia_attachment_content(att.uuid)
        except Exception as exc:
            logger.warning("Could not download FIA attachment %s: %s", att.uuid, exc)
            continue
        maintype, _, subtype = (content_type or "application/octet-stream").partition("/")
        files.append((filename, content, maintype or "application", subtype or "octet-stream"))
    return files


def count_records(tag):
    """How many events have ``tag``, from their metadata alone, for a page that
    shows the number but not the records."""
    events = _search_all(_misp(), tags=[tag], metadata=True, pythonify=True)
    return 0 if not events or isinstance(events, dict) else len(events)


# Scope categories shared by requirements (PIR/GIR) and products, in display order.
SCOPE_CATEGORIES = [
    ("Geographic scope", "geographic_scope"),
    ("Sector scope", "sectors"),
    ("Threat actors", "threat_actors"),
    ("MITRE ATT&CK techniques", "mitre_attack_techniques"),
    ("Threat types", "threat_types"),
    ("Technology", "technology"),
    ("Vendor", "vendor"),
    ("Incident", "incident"),
    ("Campaign", "campaign"),
]


def scope_stats() -> list[dict]:
    """Frequency of each scope value across the records that have scope: PIRs,
    GIRs, threat actor profiles, daily briefings and flash intel alerts.

    Returns one entry per category: {"label", "attr", "items", "total", "distinct"},
    where items is [{"value", "count", "entries"}] sorted by count descending and
    entries is the [{"kind", "label", "uuid", "retired"}] the value was counted
    from, retired being true for a retired PIR or GIR. Values that differ only in
    case are one value, and a record counts once for it.
    """
    # Entity types that have scope, with the description shown in the drill-down
    # list. The kind is what the template maps to a detail page.
    sources = [
        ("pir", list_pirs, lambda e: f"{e.pir_id} {e.question}"),
        ("gir", list_girs, lambda e: f"{e.gir_id} {e.topic}"),
        ("tap", list_threat_actor_profiles, lambda e: f"{e.tap_id} {e.title}"),
        ("briefing", list_briefings, lambda e: f"{e.date} {e.title}"),
        ("fia", list_fias, lambda e: f"{e.fia_id} {e.title}"),
    ]

    entities = []
    for kind, fetch, describe in sources:
        try:
            for entity in fetch() or []:
                entities.append((entity, {
                    "kind": kind,
                    "label": describe(entity).strip() or entity.uuid,
                    "uuid": entity.uuid,
                    "retired": kind in ("pir", "gir") and getattr(entity, "status", "") == "Retired",
                }))
        except Exception:
            logger.warning("scope_stats: %s failed", fetch.__name__)

    result = []
    for label, attr in SCOPE_CATEGORIES:
        found = {}
        for entity, ref in entities:
            for value in (getattr(entity, attr, None) or []):
                value = (value or "").strip()
                if not value:
                    continue
                refs = found.setdefault(value.casefold(), (value, []))[1]
                if ref not in refs:
                    refs.append(ref)
        items = [{"value": v, "count": len(refs), "entries": refs} for v, refs in found.values()]
        items.sort(key=lambda i: (-i["count"], i["value"].lower()))
        result.append({
            "label": label,
            "attr": attr,
            "items": items,
            "total": sum(i["count"] for i in items),
            "distinct": len(items),
        })
    return result


def product_counts_by_threat_actor_type(fias=None) -> list[dict]:
    """Count published daily briefings, flash intel alerts and threat actor
    profiles per threat actor type. A draft or a rejected alert has not gone
    out, and the analyser leaves many of those behind.

    Each row is {"actor_type", "daily_briefings", "flash_intel_alerts",
    "threat_actor_profiles", "total"}. A product with no actor type counts under
    "Unspecified", which sorts last. Used by the statistics page and dashboard;
    ``fias`` is every alert, for a caller that has them already.
    """
    try:
        briefings = [b for b in list_briefings() if b.review_state == BRIEFING_REVIEW_PUBLISHED]
    except Exception:
        briefings = []
    try:
        fias = [f for f in (list_fias() if fias is None else fias) if f.review_state == FIA_REVIEW_APPROVED]
    except Exception:
        fias = []
    try:
        taps = list_threat_actor_profiles(status="Published")
    except Exception:
        taps = []

    briefing_counter = Counter()
    for briefing in briefings or []:
        types = {
            (t or "").strip()
            for story in (getattr(briefing, "stories", []) or [])
            for t in (getattr(story, "threat_actor_types", []) or [])
            if (t or "").strip()
        }
        for actor_type in (types or {"Unspecified"}):
            briefing_counter[actor_type] += 1

    fia_counter = Counter()
    for fia in fias or []:
        types = {(t or "").strip() for t in (getattr(fia, "actor_types", []) or []) if (t or "").strip()}
        for actor_type in (types or {"Unspecified"}):
            fia_counter[actor_type] += 1

    tap_counter = Counter()
    for tap in taps or []:
        types = {(t or "").strip() for t in (getattr(tap, "actor_types", []) or []) if (t or "").strip()}
        for actor_type in (types or {"Unspecified"}):
            tap_counter[actor_type] += 1

    all_types = sorted(
        set(briefing_counter) | set(fia_counter) | set(tap_counter),
        key=lambda x: (x.lower() == "unspecified", x.lower()),
    )
    rows = []
    for actor_type in all_types:
        briefing_n = briefing_counter.get(actor_type, 0)
        fia_n = fia_counter.get(actor_type, 0)
        tap_n = tap_counter.get(actor_type, 0)
        rows.append({
            "actor_type": actor_type,
            "daily_briefings": briefing_n,
            "flash_intel_alerts": fia_n,
            "threat_actor_profiles": tap_n,
            "total": briefing_n + fia_n + tap_n,
        })
    return rows


# ── Stakeholder subscription helpers ────────────────────────────────────────

def stakeholders_subscribed_to(product_type: str) -> list:
    """Return stakeholders whose product list includes the given product type."""
    return [s for s in list_stakeholders() if product_type in (s.products or [])]


def _tlp_level(value) -> str | None:
    """The TLP level a stored value names, or None when it names none.

    Unset is amber, the default the stakeholder and product forms use. Beyond the
    form's own values this reads the spellings that turn up in MISP and in older
    data: a "tlp:" prefix, any case, stray whitespace, "amber-strict" or
    "amber_strict", and TLP 1.0's "white".
    """
    if value is None or not str(value).strip():
        return "amber"
    level = str(value).strip().lower()
    if level.startswith("tlp:"):
        level = level[4:].strip()
    level = re.sub(r"[\s_-]+", "+", level)
    level = "clear" if level == "white" else level
    return level if level in _TLP_RANK else None


def _tlp_cleared(clearance: str, tlp: str) -> bool:
    """Whether a stakeholder's clearance covers a product's classification.

    A value that names no level fails closed: a product's is read as red, so it
    reaches only red-cleared stakeholders, and a clearance's as clear. Reading
    either as amber, as before, sent a product stored as "tlp:red" to everyone
    cleared for amber.
    """
    have, need = _tlp_level(clearance), _tlp_level(tlp)
    have_rank = _TLP_RANK[have] if have is not None else _TLP_RANK["clear"]
    need_rank = _TLP_RANK[need] if need is not None else _TLP_RANK["red"]
    return have_rank >= need_rank


def strictest_tlp(levels) -> str:
    """The most restrictive of these TLP values. One that names no level counts as red."""
    return max((_tlp_level(level) or "red" for level in levels), key=_TLP_RANK.get)


def source_events_tlp(events, default):
    """Keep the default classification or the strictest source TLP, whichever is higher."""
    levels = [default]
    for event in events:
        for tag in getattr(event, "tags", []) or []:
            name = tag.name.strip()
            if not name.lower().startswith("tlp:"):
                continue
            if _tlp_level(name) is None:
                logger.warning("Unrecognised source TLP %s on %s; using red", name, event.uuid)
            levels.append(name)
    return strictest_tlp(levels)


def stakeholders_cleared_for(product_type: str, tlp: str) -> list:
    """Subscribers to `product_type` whose clearance covers its classification.

    For a product that names no audience, the daily briefing being the only one:
    recipient_preview() blocks every stakeholder once the audience is empty, so it
    cannot pick the recipients, but the classification still has to be honoured.
    """
    return [s for s in stakeholders_subscribed_to(product_type)
            if _tlp_cleared(s.tlp_clearance, tlp)]


def stakeholders_blocked_by_tlp(product_type: str, tlp: str) -> list:
    """Subscribers to `product_type` that stakeholders_cleared_for() leaves out."""
    return [s for s in stakeholders_subscribed_to(product_type)
            if not _tlp_cleared(s.tlp_clearance, tlp)]


def stakeholders_on_automated_mode(product_type: str, tlp: str) -> list:
    """Stakeholders who take `product_type` unattended and are cleared for its TLP.

    The audience test recipient_preview() applies is left out here on purpose: a
    product the analyser publishes has no analyst to pick an audience, and putting
    a product on automated mode is the stakeholder's own statement that they want
    every one of them. TLP clearance still decides.
    """
    return [s for s in stakeholders_cleared_for(product_type, tlp)
            if (s.product_modes or {}).get(product_type) == "automated"]


def _roles_as_audience(stakeholders) -> str:
    return ", ".join(_audience_roles(", ".join(s.role for s in stakeholders if s.role)))


def requirement_audience(requirements, stakeholders) -> str:
    """The audience of a product PIRs or GIRs asked for: the roles of their
    owners and of the stakeholders they are distributed to."""
    return _roles_as_audience(
        s for s in stakeholders
        if any(s.uuid == r.owner_uuid or _matches_distribution_entry(r.distribution, s.uuid, s.name, s.email)
               for r in requirements))


def subscriber_audience(product_type: str, tlp: str) -> str:
    """The audience that reaches every stakeholder a product can go to: the
    roles of its subscribers cleared for its TLP."""
    return _roles_as_audience(stakeholders_cleared_for(product_type, tlp))


def _audience_roles(audience_str: str) -> list:
    """The roles of an audience under the names the forms offer, each once, in
    order. A product saved by an older version may have "soc" or "IR"."""
    roles = []
    for part in (audience_str or "").split(","):
        role = _canonical_role(part)
        if role and role not in roles:
            roles.append(role)
    return roles


def _audiences(audience_str: str) -> set:
    return set(_audience_roles(audience_str))


def has_audience(product, role) -> bool:
    return role in _audiences(product.audience)


# How a product matches each filter of the product lists, by filter name. The
# list pages and the API both filter with product_filters(), so a filter works
# the same in both.
_PRODUCT_FILTERS = {
    "review_state": lambda product, value: product.review_state == value,
    "status": lambda product, value: product.status == value,
    "priority": lambda product, value: product.priority == value,
    "tlp": lambda product, value: tlp_of(product) == value.upper(),
    "audience": lambda product, value: has_audience(product, value),
    "exploitation": lambda product, value: vea_exploitation(product) == value,
}


def product_filters(**filters):
    """The tests of the filters that are set, by name, for webapp.utils.matching()."""
    return {name: partial(_PRODUCT_FILTERS[name], value=value) for name, value in filters.items() if value}


def audience_counts(products) -> list:
    """[(role, how many)] of the audiences of ``products``, for the bar above
    their list, in the order of the stakeholder roles."""
    return ordered_counts((role for p in products for role in _audiences(p.audience)), STAKEHOLDER_ROLES)


def eligible_recipients(product_type: str, tlp: str, audience_str: str) -> list:
    """The stakeholders a product is delivered to: the ones recipient_preview() marks green."""
    audiences = _audiences(audience_str)
    return [s for s in stakeholders_cleared_for(product_type, tlp)
            if _canonical_role(s.role or "") in audiences]


def recipient_preview(product_type: str, tlp: str, audience_str: str) -> list:
    """Return eligibility data for all stakeholders for a given product.

    Each entry is a dict with keys: name, role, uuid, status ('green'/'yellow'/'grey'), reason.
    Green = all conditions met. Yellow = subscribed but TLP or audience blocks delivery.
    Grey = not subscribed to this product type.
    """
    audiences = _audiences(audience_str)
    result = []
    for s in list_stakeholders():
        subscribed = product_type in (s.products or [])
        tlp_ok = _tlp_cleared(s.tlp_clearance, tlp)
        audience_ok = _canonical_role(s.role or "") in audiences
        if subscribed and tlp_ok and audience_ok:
            status = "green"
            reason = "Receives this product (subscribed, TLP ok, audience match)"
        elif subscribed and not tlp_ok:
            status = "yellow"
            reason = f"Subscribed but TLP clearance ({s.tlp_clearance}) is below product TLP ({tlp or 'amber'})"
        elif subscribed and not audience_ok:
            status = "yellow"
            reason = f"Subscribed but role '{s.role or 'none'}' not in product audience ({audience_str or 'none'})"
        else:
            status = "grey"
            reason = f"Not subscribed to {product_type}"
        result.append({
            "name": s.name,
            "role": s.role,
            "uuid": s.uuid,
            "status": status,
            "reason": reason,
        })
    result.sort(key=lambda x: ({"green": 0, "yellow": 1, "grey": 2}[x["status"]], x["role"], x["name"]))
    return result


# ── Vulnerability Exploitation Advisory (VEA) ────────────────────────────────


VEA_REVIEW_DRAFT = "draft"
VEA_REVIEW_PENDING = "pending-review"
VEA_REVIEW_APPROVED = "approved"
VEA_REVIEW_REJECTED = "rejected"
VEA_REVIEW_STATES = [VEA_REVIEW_DRAFT, VEA_REVIEW_PENDING, VEA_REVIEW_APPROVED, VEA_REVIEW_REJECTED]

VEA_EXPLOIT_AVAILABILITY = ["Weaponised", "PoC public", "None known", "Unknown"]
VEA_EXPLOIT_COMPLEXITY = ["Low", "Medium", "High", "Unknown"]
VEA_ACTOR_INTEREST = ["Ransomware", "APT", "Opportunistic", "Multiple", "None observed", "Unknown"]
VEA_CISA_KEV = ["Yes", "No", "Unknown"]
# What the list says of an advisory's exploitation, and filters it on: seen
# exploited, listed by CISA as known exploited, or else how far an exploit is.
VEA_EXPLOITATION = ["Active", "KEV listed"] + VEA_EXPLOIT_AVAILABILITY


def _vea_obj(data):
    obj = _build_obj("zsazsa-vea")
    _oa(obj, "vea-id", data.get("vea_id"))
    _oa(obj, "cve-id", data.get("cve_id"))
    _oa(obj, "summary", data.get("summary"))
    _oa(obj, "cvss", data.get("cvss"))
    _oa(obj, "cwe", data.get("cwe"))
    _oa(obj, "title", data.get("title"))
    _oa(obj, "tlp", data.get("tlp", "amber"))
    _oa(obj, "author", data.get("author"))
    _oa(obj, "audience", data.get("audience"))
    _oa(obj, "affected-product", data.get("affected_product"))
    _oa(obj, "affected-versions", data.get("affected_versions"))
    _oa(obj, "fixed-version", data.get("fixed_version"))
    _oa(obj, "exposure", data.get("exposure"))
    _oa(obj, "observed-exploitation", data.get("observed_exploitation"))
    _oa(obj, "exploit-availability", data.get("exploit_availability"))
    _oa(obj, "exploitation-complexity", data.get("exploitation_complexity"))
    _oa(obj, "threat-actor-interest", data.get("threat_actor_interest"))
    _oa(obj, "cisa-kev", data.get("cisa_kev"))
    _oa(obj, "source-description", data.get("source_description"))
    _oa(obj, "source-reliability", data.get("source_reliability"))
    _oa(obj, "information-credibility", data.get("information_credibility"))
    _oa(obj, "worst-case", data.get("worst_case"))
    _oa(obj, "most-likely", data.get("most_likely"))
    _oa(obj, "immediate-actions", _join_lines(data.get("immediate_actions")))
    _oa(obj, "patch-sla-internet", data.get("patch_sla_internet"))
    _oa(obj, "patch-sla-internal", data.get("patch_sla_internal"))
    _oa(obj, "target-patch-version", data.get("target_patch_version"))
    _oa(obj, "exploitation-indicators", _join_lines(data.get("exploitation_indicators")))
    _oa(obj, "detection-rules", _join_lines(data.get("detection_rules")))
    _oa(obj, "references", _join_lines(data.get("references")))
    _oa(obj, "feedback-deadline", data.get("feedback_deadline"))
    _oa(obj, "review-state", data.get("review_state", VEA_REVIEW_DRAFT))
    _oa(obj, "rejection-reason", data.get("rejection_reason"))
    src_uuids, src_hints = _normalise_source_uuids_and_hints(
        data.get("source_event_uuids"),
        data.get("source_event_uuid"),
        data.get("source_event_hints"),
    )
    _oa_json(obj, "source-event-uuid", src_uuids)
    _oa_json(obj, "source-event-hints", src_hints)
    _oa(obj, "linked-pir-uuid", data.get("linked_pir_uuid"))
    _oa_json(obj, "context-tags", data.get("context_tags", []))
    _oa(obj, "analyser-reason", data.get("analyser_reason"))
    _oa_json(obj, "cve-baselines", data.get("cve_baselines") or {})
    _oa(obj, "creator", data.get("creator"))
    _oa(obj, "approved-by", data.get("approved_by"))
    return obj


# Every field of an advisory, named as _vea_obj() takes them and as _vea_ns()
# reads them back; see _record_data().
_VEA_FIELDS = (
    "vea_id", "cve_id", "summary", "cvss", "cwe", "title", "tlp", "author",
    "audience", "affected_product", "affected_versions", "fixed_version",
    "exposure", "observed_exploitation", "exploit_availability",
    "exploitation_complexity", "threat_actor_interest", "cisa_kev",
    "source_description", "source_reliability", "information_credibility",
    "worst_case", "most_likely", "immediate_actions", "patch_sla_internet",
    "patch_sla_internal", "target_patch_version", "exploitation_indicators",
    "detection_rules", "references", "feedback_deadline", "review_state",
    "rejection_reason", "source_event_uuids", "source_event_hints",
    "linked_pir_uuid", "context_tags", "analyser_reason", "cve_baselines", "creator", "approved_by",
)


def _vea_ns(event):
    uuid = event.uuid
    obj = _get_obj(event, "zsazsa-vea")

    def g(rel):
        return _obj_attr(obj, rel) or ""

    source_event_uuids = _parse_source_uuid_blob(g("source-event-uuid"))
    try:
        _src_hints_parsed = json.loads(g("source-event-hints") or "{}")
    except Exception:
        _src_hints_parsed = {}
    source_event_hints = _clean_source_hints(_src_hints_parsed, source_event_uuids)

    return SimpleNamespace(
        id=uuid,
        uuid=uuid,
        misp_url=f"{config.MISP_WEBAPP_URL}/events/view/{uuid}",
        history_url=f"{config.MISP_WEBAPP_URL}/audit_logs/eventIndex/{uuid}",
        vea_id=g("vea-id"),
        cve_id=g("cve-id"),
        summary=g("summary"),
        cvss=g("cvss"),
        cwe=g("cwe"),
        title=g("title"),
        tlp=g("tlp") or "amber",
        author=g("author"),
        audience=", ".join(_audience_roles(g("audience"))),
        affected_product=g("affected-product"),
        affected_versions=g("affected-versions"),
        fixed_version=g("fixed-version"),
        exposure=g("exposure"),
        observed_exploitation=g("observed-exploitation"),
        exploit_availability=g("exploit-availability"),
        exploitation_complexity=g("exploitation-complexity"),
        threat_actor_interest=g("threat-actor-interest"),
        cisa_kev=g("cisa-kev"),
        source_description=g("source-description"),
        source_reliability=g("source-reliability"),
        information_credibility=g("information-credibility"),
        worst_case=g("worst-case"),
        most_likely=g("most-likely"),
        immediate_actions=g("immediate-actions").splitlines(),
        patch_sla_internet=g("patch-sla-internet"),
        patch_sla_internal=g("patch-sla-internal"),
        target_patch_version=g("target-patch-version"),
        exploitation_indicators=g("exploitation-indicators").splitlines(),
        detection_rules=g("detection-rules").splitlines(),
        references=g("references").splitlines(),
        feedback_deadline=_parse_date(g("feedback-deadline")),
        review_state=g("review-state") or VEA_REVIEW_DRAFT,
        rejection_reason=g("rejection-reason"),
        source_event_uuids=source_event_uuids,
        source_event_hints=source_event_hints,
        source_event_uuid=source_event_uuids[0] if source_event_uuids else "",
        linked_pir_uuid=g("linked-pir-uuid"),
        context_tags=_json_list(g("context-tags")),
        analyser_reason=g("analyser-reason"),
        # {CVE: {"cvss", "cisa_kev"}} as the analyser found each when it made
        # the draft: what a later change of a CVE is measured against.
        cve_baselines=_json_dict(g("cve-baselines")),
        creator=g("creator"),
        approved_by=g("approved-by"),
        published=bool(getattr(event, "published", False)),
        published_at=_published_at(event),
        created_at=_parse_dt(event.date.isoformat() if event.date else None),
    )


def vea_exploitation(vea) -> str:
    """How far a CVE of an advisory is exploited: "Active" when exploitation was
    observed, "KEV listed", or what is known of an exploit."""
    if "yes" in (vea.observed_exploitation or "").lower():
        return "Active"
    if vea.cisa_kev == "Yes":
        return "KEV listed"
    return vea.exploit_availability or "Unknown"


def _vea_id_from_event_id(event_id):
    return f"VEA-{int(event_id):05d}"


def render_vea_markdown(vea, vea_id=None, preview_url: str = ""):
    vid = vea_id or vea.vea_id or "VEA-#####"
    date_str = (vea.created_at or datetime.now(timezone.utc)).strftime("%Y-%m-%d")

    def bullets(items):
        return "\n".join(f"- {ln}" for ln in items) if items else "- (none recorded)"

    source_refs = source_event_urls(getattr(vea, "source_event_uuids", []) or [],
                                    getattr(vea, "source_event_hints", {}) or {})

    lines = [
        f"# Vulnerability advisory: {vea.cve_id or vid}",
        "",
        f"**ID:** {vid}",
        f"**Classification:** tlp:{vea.tlp}",
        f"**Date:** {date_str}",
        f"**Author:** {vea.author or 'unknown'}",
        f"**Audience:** {vea.audience or 'vulnerability management, SOC, application owners'}",
        f"**CVSS:** {vea.cvss or '-'}",
        f"**CWE:** {vea.cwe or '-'}",
        "",
        "---",
        "",
        "## Summary",
        "",
        nest_headings(vea.summary) or f"{vea.cve_id or 'This vulnerability'} affects {vea.affected_product or 'affected product'}.",
        "",
        "---",
        "",
        "## Affected technology",
        "",
        "| Field | Details |",
        "|-------|---------|",
        f"| **Product** | {vea.affected_product or '-'} |",
        f"| **Affected versions** | {vea.affected_versions or '-'} |",
        f"| **Fixed version** | {vea.fixed_version or '-'} |",
        f"| **Our exposure** | {vea.exposure or '-'} |",
        "",
        "---",
        "",
        "## Exploitation status",
        "",
        "| Factor | Assessment |",
        "|--------|------------|",
        f"| **Observed exploitation** | {vea.observed_exploitation or '-'} |",
        f"| **Exploit availability** | {vea.exploit_availability or '-'} |",
        f"| **Exploitation complexity** | {vea.exploitation_complexity or '-'} |",
        f"| **Threat actor interest** | {vea.threat_actor_interest or '-'} |",
        f"| **CISA KEV listed** | {vea.cisa_kev or '-'} |",
        "",
        f"**Source:** {vea.source_description or 'unspecified'}",
        f"**Source reliability:** {vea.source_reliability or '-'}",
        f"**Information credibility:** {vea.information_credibility or '-'}",
        "",
        "---",
        "",
        "## Risk assessment",
        "",
        f"**Worst case:** {vea.worst_case or '-'}",
        "",
        f"**Most likely:** {vea.most_likely or '-'}",
        "",
        "---",
        "",
        "## Recommended actions",
        "",
        "### Immediate",
        "",
        nest_headings(markdown_list(vea.immediate_actions), levels=3) or "- (none recorded)",
        "",
        "### Patch timeline",
        "",
        "| Asset category | Target SLA | Owner |",
        "|----------------|------------|-------|",
        f"| Internet-facing production | {vea.patch_sla_internet or 'TBD'} | - |",
        f"| Internal production | {vea.patch_sla_internal or 'TBD'} | - |",
        "",
        f"**Target patch version:** {vea.target_patch_version or '-'}",
        "",
        "---",
        "",
        "## Detection guidance",
        "",
        "**Indicators of exploitation:**",
        "",
        bullets(vea.exploitation_indicators),
        "",
        "**Detection rules:**",
        "",
        bullets(vea.detection_rules),
        "",
        "---",
        "",
        "## References",
        "",
        bullets(list(dict.fromkeys((vea.references or []) + source_refs))),
    ]
    if getattr(vea, "feedback_deadline", None):
        lines.extend([
            "",
            "---",
            "",
            "## Feedback requested",
            "",
            f"Please report findings to the CTI team by {vea.feedback_deadline.isoformat()}.",
        ])
    if preview_url:
        lines += ["", f"[Open advisory]({preview_url})"]
    return "\n".join(lines)


def list_veas(review_state=None, strict=False):
    events = _tagged_events(config.TAG_VEA, strict)
    result = [_vea_ns(e) for e in events]
    if review_state:
        result = [v for v in result if v.review_state == review_state]
    result.sort(key=lambda v: v.vea_id, reverse=True)
    return result


def get_vea(uuid):
    event = _zsazsa_event(uuid, "zsazsa-vea", config.TAG_VEA)
    return None if event is None else _vea_ns(event)


def create_vea(data, creator=""):
    """Create a vulnerability advisory; returns (uuid, vea_id). ``creator`` names
    who made it when that is not the user of the request, as for the analyser."""
    misp = _misp()
    cve = (data.get("cve_id") or "").strip()
    title = (data.get("title") or cve or "Untitled").strip()
    info = f"[zsazsa:vea] {cve}: {title}" if cve else f"[zsazsa:vea] {title}"
    data.setdefault("review_state", VEA_REVIEW_DRAFT)
    extra = [f'tlp:{data.get("tlp", "amber")}', f'workflow:state="{_WORKFLOW_STATES[data["review_state"]]}"']
    if data.get("source_reliability"):
        extra.append(f'admiralty-scale:source-reliability="{data["source_reliability"].lower()}"')

    event = _make_event(info, extra_tags=extra)
    src_uuids, src_hints = _normalise_source_uuids_and_hints(
        data.get("source_event_uuids") or [],
        data.get("source_event_uuid"),
        data.get("source_event_hints"),
    )
    if src_uuids:
        event.extends_uuid = src_uuids[0]

    result = _add_event(misp, event, [config.TAG_VEA], "VEA")
    uuid = _event_uuid(result)

    vea_id = _vea_id_from_event_id(result.id)
    data["vea_id"] = vea_id
    data["creator"] = creator or misp_session.current_user_email()
    if data["review_state"] == VEA_REVIEW_APPROVED:
        data["approved_by"] = creator or misp_session.current_user_email()
    try:
        _check(misp.add_object(_event_ref(result), _vea_obj(data)), "add VEA object")
        vea = _vea_ns(_check(misp.get_event(uuid, pythonify=True), "read the new VEA"))
        _write_product_report(misp, uuid, vea_id, render_vea_markdown(vea, vea_id))
    except Exception:
        _delete_unfinished(misp, uuid, "VEA")
        raise
    for uid in src_uuids:
        _tag_scraper_event_as_product_source(
            uid, "vea", source_id=src_hints.get(uid, ""))
    return uuid, vea_id


def update_vea(uuid, data):
    misp = _misp()
    event = _zsazsa_event(uuid, "zsazsa-vea", config.TAG_VEA)
    if event is None:
        raise RuntimeError(f"VEA event {uuid} not found")
    before = _sources_of(_vea_ns(event))

    old = _get_obj(event, "zsazsa-vea")
    vea_id = (data.get("vea_id") or (_obj_attr(old, "vea-id") if old else None)
              or _vea_id_from_event_id(event.id))
    data["vea_id"] = vea_id
    old_review_state = _obj_attr(old, "review-state") if old else None
    new_review_state = data.get("review_state", VEA_REVIEW_DRAFT)
    if new_review_state == VEA_REVIEW_APPROVED and old_review_state != VEA_REVIEW_APPROVED:
        data["approved_by"] = misp_session.current_user_email()
    else:
        data.setdefault("approved_by", _obj_attr(old, "approved-by") or "")
    if old:
        data["creator"] = _obj_attr(old, "creator") or ""
        # Only the analyser sets them, when it makes the draft.
        data["analyser_reason"] = _obj_attr(old, "analyser-reason") or ""
        data["cve_baselines"] = _json_dict(_obj_attr(old, "cve-baselines"))
    obj = _vea_obj(data)
    _sync_object_attributes(misp, event, "zsazsa-vea", obj, "VEA")

    cve = (data.get("cve_id") or "").strip()
    title = (data.get("title") or cve or "Untitled").strip()
    info = f"[zsazsa:vea] {cve}: {title}" if cve else f"[zsazsa:vea] {title}"
    _check(misp.update_event({"Event": {"id": event.id, "info": info}}), "rename the VEA")
    _sync_tlp_tag(misp, event, _obj_attr(obj, "tlp"))
    tagger.set_workflow_state(misp, event, _WORKFLOW_STATES[new_review_state])

    refreshed = _check(misp.get_event(uuid, pythonify=True), "read the changed VEA back")
    vea = _vea_ns(refreshed)
    _write_product_report(misp, uuid, vea_id, render_vea_markdown(vea, vea_id), _product_reports(refreshed, "VEA-"))
    _retag_product_sources("vea", before, _sources_of(vea), vea_source_uuids)
    return uuid, vea_id


def set_vea_review_state(uuid, state, reason=None):
    if state not in VEA_REVIEW_STATES:
        raise ValueError(f"invalid VEA review state: {state}")
    event = _zsazsa_event(uuid, "zsazsa-vea", config.TAG_VEA)
    if event is None:
        raise RuntimeError(f"VEA event {uuid} not found")
    vea = _vea_ns(event)
    update_vea(uuid, _record_data(vea, _VEA_FIELDS, review_state=state,
                                  rejection_reason=reason or vea.rejection_reason))


def publish_vea(uuid):
    set_vea_review_state(uuid, VEA_REVIEW_APPROVED)
    return publish_event(_misp(), uuid, f"VEA {uuid}")


def reject_vea(uuid, reason=""):
    set_vea_review_state(uuid, VEA_REVIEW_REJECTED, reason=reason)


def delete_vea(uuid, expected_state=None):
    vea = _vea_ns(_delete_record(
        uuid, "zsazsa-vea", config.TAG_VEA, "VEA", expected_state=expected_state))
    _retag_product_sources("vea", _sources_of(vea), {}, vea_source_uuids,
                           read_again="" if vea.review_state == VEA_REVIEW_REJECTED else "vea")


# ── Detection Engineering Request ────────────────────────────────────────────
# A request from CTI to the detection engineering team: "build a detection for
# this technique/actor/campaign". review_state is the publish workflow (has
# this request been sent to the team yet); status is the team's own progress
# tracker on the actual engineering work, updated independently afterwards.

DER_REVIEW_DRAFT = "draft"
DER_REVIEW_PENDING = "pending-review"
DER_REVIEW_APPROVED = "approved"
DER_REVIEW_REJECTED = "rejected"
DER_REVIEW_STATES = [DER_REVIEW_DRAFT, DER_REVIEW_PENDING, DER_REVIEW_APPROVED, DER_REVIEW_REJECTED]

DER_PRIORITIES = ["Low", "Medium", "High", "Critical"]
# The engineering status is stored as its display label, so these literals are
# what existing requests already hold in MISP; they cannot be renamed without
# migrating them. "Pending" here is the team's untriaged column and has nothing
# to do with DER_REVIEW_PENDING ("pending-review"), which is the publish
# workflow waiting on a reviewer. A request can sit in both at once.
DER_STATUS_PENDING = "Pending"
DER_STATUS_IN_DEV = "In Dev"
DER_STATUS_IN_TEST = "In Test"
DER_STATUS_ACTIVE = "Active"
DER_STATUS_RETIRED = "Retired"
DER_STATUSES = [DER_STATUS_PENDING, DER_STATUS_IN_DEV, DER_STATUS_IN_TEST,
                DER_STATUS_ACTIVE, DER_STATUS_RETIRED]

# Formats Rulezet's public /validate endpoint knows how to check.
DER_FORMATS = ["yara", "sigma", "suricata", "zeek", "wazuh", "nse", "crs",
               "nova", "splunk", "elastic", "sagan", "kql", "atr", "kunai"]

# What the validator expects to be given for each of them, shown next to the
# draft rule. Most of these want a whole rule document rather than the query
# on its own, and a bare query comes back as "Empty or invalid YAML content",
# which does not say what was wrong.
DER_FORMAT_HINTS = {
    "yara": "One or more complete YARA rules.",
    "sigma": "A complete Sigma rule in YAML, with its logsource and detection blocks.",
    "suricata": "Suricata rule syntax, one rule per line.",
    "zeek": "Zeek script source.",
    "wazuh": "Wazuh rules as XML.",
    "nse": "An Nmap NSE script, in Lua.",
    "crs": "ModSecurity CRS rules.",
    "nova": "A NOVA rule, including its meta section.",
    "splunk": "A Splunk Security Content detection in YAML, with the query under search:.",
    "elastic": "An Elastic detection rule in TOML.",
    "sagan": "Sagan rule syntax, one rule per line.",
    "kql": "A KQL query.",
    "atr": "A complete rule document in YAML.",
    "kunai": "A complete rule document in YAML.",
}


def _der_obj(data):
    obj = _build_obj("zsazsa-detection-eng-request")
    _oa(obj, "der-id", data.get("der_id"))
    _oa(obj, "title", data.get("title"))
    _oa_json(obj, "technique", data.get("technique", []))
    _oa(obj, "cve-ids", _join_lines(data.get("cve_ids")))
    _oa(obj, "log-sources", _join_lines(data.get("log_sources")))
    _oa(obj, "hypothesis", data.get("hypothesis"))
    _oa(obj, "expected-output", data.get("expected_output"))
    _oa(obj, "existing-coverage", _join_lines(data.get("existing_coverage")))
    _oa(obj, "test-cases", _join_lines(data.get("test_cases")))
    _oa(obj, "format", data.get("format"))
    _oa(obj, "draft-rule", data.get("draft_rule"))
    _oa(obj, "priority", data.get("priority"))
    _oa(obj, "status", data.get("status", DER_STATUS_PENDING))
    _oa(obj, "tlp", data.get("tlp", "amber"))
    _oa(obj, "author", data.get("author"))
    _oa(obj, "audience", data.get("audience"))
    _oa(obj, "review-state", data.get("review_state", DER_REVIEW_DRAFT))
    _oa(obj, "rejection-reason", data.get("rejection_reason"))
    src_uuids, src_hints = _normalise_source_uuids_and_hints(
        data.get("source_event_uuids"),
        data.get("source_event_uuid"),
        data.get("source_event_hints"),
    )
    _oa_json(obj, "source-event-uuid", src_uuids)
    _oa_json(obj, "source-event-hints", src_hints)
    _oa(obj, "linked-pir-uuid", data.get("linked_pir_uuid"))
    _oa(obj, "creator", data.get("creator"))
    _oa(obj, "approved-by", data.get("approved_by"))
    return obj


def _der_ns(event):
    uuid = event.uuid
    obj = _get_obj(event, "zsazsa-detection-eng-request")

    def g(rel):
        return _obj_attr(obj, rel) or ""

    source_event_uuids = _parse_source_uuid_blob(g("source-event-uuid"))
    try:
        _src_hints_parsed = json.loads(g("source-event-hints") or "{}")
    except Exception:
        _src_hints_parsed = {}
    source_event_hints = _clean_source_hints(_src_hints_parsed, source_event_uuids)

    return SimpleNamespace(
        id=uuid,
        uuid=uuid,
        misp_url=f"{config.MISP_WEBAPP_URL}/events/view/{uuid}",
        history_url=f"{config.MISP_WEBAPP_URL}/audit_logs/eventIndex/{uuid}",
        der_id=g("der-id"),
        title=g("title"),
        technique=_json_list(g("technique")),
        cve_ids=g("cve-ids").splitlines(),
        log_sources=g("log-sources").splitlines(),
        hypothesis=g("hypothesis"),
        expected_output=g("expected-output"),
        existing_coverage=g("existing-coverage").splitlines(),
        format=g("format"),
        draft_rule=g("draft-rule"),
        test_cases=g("test-cases").splitlines(),
        priority=g("priority"),
        status=g("status") or DER_STATUS_PENDING,
        tlp=g("tlp") or "amber",
        author=g("author"),
        audience=", ".join(_audience_roles(g("audience"))),
        review_state=g("review-state") or DER_REVIEW_DRAFT,
        rejection_reason=g("rejection-reason"),
        source_event_uuids=source_event_uuids,
        source_event_hints=source_event_hints,
        source_event_uuid=source_event_uuids[0] if source_event_uuids else "",
        linked_pir_uuid=g("linked-pir-uuid"),
        creator=g("creator"),
        approved_by=g("approved-by"),
        published=bool(getattr(event, "published", False)),
        published_at=_published_at(event),
        created_at=_parse_dt(event.date.isoformat() if event.date else None),
    )


# Every field of a request, named as _der_obj() takes them and as _der_ns()
# reads them back; see _record_data().
_DER_FIELDS = (
    "der_id", "title", "technique", "cve_ids", "log_sources", "hypothesis",
    "expected_output", "existing_coverage", "test_cases", "format",
    "draft_rule", "priority", "status", "tlp", "author", "audience",
    "review_state", "rejection_reason", "source_event_uuids",
    "source_event_hints", "linked_pir_uuid", "creator", "approved_by",
)


def _der_data(der, **overrides):
    """The write dict for update_der(), taken from a stored request."""
    return _record_data(der, _DER_FIELDS, **overrides)


def der_field_errors(data):
    """What is wrong with the fields of a detection engineering request, one
    message each. The web form and the API both check with this, and only the
    fields in data are checked, so an API change is checked on its own.

    Techniques are left out: the form keeps ones that are not in the ATT&CK
    galaxy, typed in while MISP was out of reach or brought in from a source
    event.
    """
    errors = []
    if "title" in data and not data["title"].strip():
        errors.append("A title is required.")
    not_cves = [c for c in data.get("cve_ids", []) if not CVE_RE.fullmatch(c)]
    if not_cves:
        errors.append(f"Not a CVE ID: {', '.join(not_cves)}. Write each as CVE-2024-3400.")
    if data.get("priority") and data["priority"] not in DER_PRIORITIES:
        errors.append(f"The priority has to be one of: {', '.join(DER_PRIORITIES)}, or none.")
    if data.get("format") and data["format"] not in DER_FORMATS:
        errors.append(f"The format has to be one of: {', '.join(DER_FORMATS)}, or none.")
    if "tlp" in data and data["tlp"] not in TLP_LEVELS:
        errors.append(f"The TLP has to be one of: {', '.join(TLP_LEVELS)}.")
    roles = [role for role in data.get("audience", "").split(", ") if role]
    not_roles = [role for role in roles if role not in STAKEHOLDER_ROLES]
    if not_roles:
        errors.append(f"Not a stakeholder role for the audience: {', '.join(not_roles)}.")
    return errors


def _der_id_from_event_id(event_id):
    return f"DER-{int(event_id):05d}"


def render_der_markdown(der, der_id=None, preview_url: str = ""):
    did = der_id or der.der_id or "DER-#####"
    date_str = (der.created_at or datetime.now(timezone.utc)).strftime("%Y-%m-%d")

    def bullets(items):
        return "\n".join(f"- {ln}" for ln in items) if items else "- (none recorded)"

    # Markdown, or one item per line for a request saved before it was.
    def markdown_items(lines):
        return nest_headings(markdown_list(lines)) or "- (none recorded)"

    lines = [
        f"# Detection engineering request: {der.title or did}",
        "",
        f"**ID:** {did}",
        f"**Classification:** tlp:{der.tlp}",
        f"**Date:** {date_str}",
        f"**Author:** {der.author or 'unknown'}",
        f"**Audience:** {der.audience or 'detection engineering'}",
        f"**Priority:** {der.priority or '-'}",
        f"**Status:** {der.status or DER_STATUS_PENDING}",
        f"**Format:** {der.format or '-'}",
        "",
        "---",
        "",
        "## Trigger / hypothesis",
        "",
        nest_headings(der.hypothesis) or "_To be defined._",
        "",
        "---",
        "",
        "## MITRE ATT&CK technique(s)",
        "",
        bullets(der.technique),
        "",
        "---",
        "",
    ]
    # Left out when empty: most requests are for a technique, not a
    # vulnerability.
    if der.cve_ids:
        lines += ["## CVE(s)", "", bullets(der.cve_ids), "", "---", ""]
    lines += [
        "## Log sources",
        "",
        markdown_items(der.log_sources),
        "",
        "---",
        "",
        "## Expected rule output",
        "",
        nest_headings(der.expected_output) or "_To be defined._",
        "",
        "---",
        "",
        "## Existing coverage (Rulezet)",
        "",
        bullets(der.existing_coverage),
        "",
        "---",
        "",
        "## Test cases",
        "",
        markdown_items(der.test_cases),
    ]
    if der.draft_rule:
        lines += [
            "",
            "---",
            "",
            f"## Draft rule ({der.format or 'unspecified format'})",
            "",
            "```" + (der.format or ""),
            der.draft_rule,
            "```",
        ]
    if preview_url:
        lines += ["", "---", "", f"[Open request]({preview_url})"]
    return "\n".join(lines)


def _der_source_uuids() -> set:
    return {uuid for der in list_ders(strict=True) for uuid in der.source_event_uuids}


def list_ders(strict=False):
    """Every detection engineering request, newest first. With ``strict``, a
    search MISP failed raises instead of reading as no requests."""
    result = [_der_ns(e) for e in _tagged_events(config.TAG_DETECTION_ENG, strict=strict)]
    result.sort(key=lambda d: d.der_id, reverse=True)
    return result


def get_der(uuid):
    event = _zsazsa_event(uuid, "zsazsa-detection-eng-request", config.TAG_DETECTION_ENG)
    return None if event is None else _der_ns(event)


def create_der(data):
    misp = _misp()
    title = (data.get("title") or "Untitled").strip()
    info = f"[zsazsa:der] {title}"
    data.setdefault("review_state", DER_REVIEW_DRAFT)
    extra = [f'tlp:{data.get("tlp", "amber")}', f'workflow:state="{_WORKFLOW_STATES[data["review_state"]]}"']

    event = _make_event(info, extra_tags=extra)
    src_uuids, src_hints = _normalise_source_uuids_and_hints(
        data.get("source_event_uuids") or [],
        data.get("source_event_uuid"),
        data.get("source_event_hints"),
    )
    if src_uuids:
        event.extends_uuid = src_uuids[0]

    result = _add_event(misp, event, [config.TAG_DETECTION_ENG], "detection engineering request")
    uuid = _event_uuid(result)

    der_id = _der_id_from_event_id(result.id)
    data["der_id"] = der_id
    data.setdefault("status", DER_STATUS_PENDING)
    data["creator"] = misp_session.current_user_email()
    if data["review_state"] == DER_REVIEW_APPROVED:
        data["approved_by"] = misp_session.current_user_email()
    try:
        _check(misp.add_object(_event_ref(result), _der_obj(data)), "add DER object")
        der = _der_ns(_check(misp.get_event(uuid, pythonify=True), "read the new DER"))
        _write_product_report(misp, uuid, der_id, render_der_markdown(der, der_id))
    except Exception:
        _delete_unfinished(misp, uuid, "DER")
        raise
    for uid in src_uuids:
        _tag_scraper_event_as_product_source(uid, "detection-eng-request", source_id=src_hints.get(uid, ""))
    return uuid, der_id


# A request is read, changed and written back in several MISP calls. Two
# changes overlapping (two API calls, or the API and an analyst) would each
# delete fields the other wrote and leave a report each. zsazsa runs as one
# process (INSTALL.md), so a process lock is enough, as for the briefings.
_der_write_lock = threading.RLock()


def update_der(uuid, data):
    """Write data over the request."""
    with _der_write_lock:
        event = _zsazsa_event(uuid, "zsazsa-detection-eng-request", config.TAG_DETECTION_ENG)
        if event is None:
            raise RuntimeError(f"DER event {uuid} not found")
        der = _write_der(event, data)
    return uuid, der.der_id


def change_der(uuid, changes, refuse_published=False, hidden=None):
    """Change the fields in ``changes`` and keep what the others have stored.

    The request is read here, right before it is written, so that a review
    made since the caller last saw it is not written over. Returns the request
    as MISP has it afterwards, or None when there is no such request. With
    ``refuse_published``, a published request raises ValueError. ``hidden``
    says whether the caller may not see the request, which is then read as
    there being none.
    """
    with _der_write_lock:
        event = _zsazsa_event(uuid, "zsazsa-detection-eng-request", config.TAG_DETECTION_ENG)
        if event is None:
            return None
        der = _der_ns(event)
        if hidden and hidden(der):
            return None
        if refuse_published and der.review_state == DER_REVIEW_APPROVED:
            raise ValueError(f"{der.der_id} is published and can no longer be changed.")
        if not changes:
            return der
        return _write_der(event, _der_data(der, **changes))


def _write_der(event, data):
    """Write data over the request read as ``event``, and return it as stored."""
    misp = _misp()
    uuid = event.uuid
    before = _sources_of(_der_ns(event))

    old = _get_obj(event, "zsazsa-detection-eng-request")
    der_id = (data.get("der_id") or (_obj_attr(old, "der-id") if old else None)
              or _der_id_from_event_id(event.id))
    data["der_id"] = der_id
    old_review_state = _obj_attr(old, "review-state") if old else None
    new_review_state = data.get("review_state", DER_REVIEW_DRAFT)
    if new_review_state == DER_REVIEW_APPROVED and old_review_state != DER_REVIEW_APPROVED:
        data["approved_by"] = misp_session.current_user_email()
    else:
        data.setdefault("approved_by", _obj_attr(old, "approved-by") or "")
    data.setdefault("status", (_obj_attr(old, "status") if old else "") or DER_STATUS_PENDING)
    if old:
        data["creator"] = _obj_attr(old, "creator") or ""
    obj = _der_obj(data)
    _sync_object_attributes(misp, event, "zsazsa-detection-eng-request", obj, "DER")

    title = (data.get("title") or "Untitled").strip()
    _check(misp.update_event({"Event": {"id": event.id, "info": f"[zsazsa:der] {title}"}}), "rename the DER")
    _sync_tlp_tag(misp, event, _obj_attr(obj, "tlp"))
    tagger.set_workflow_state(misp, event, _WORKFLOW_STATES[new_review_state])

    refreshed = _check(misp.get_event(uuid, pythonify=True), "read the changed DER back")
    der = _der_ns(refreshed)
    _write_product_report(misp, uuid, der_id, render_der_markdown(der, der_id), _product_reports(refreshed, "DER-"))
    _retag_product_sources("detection-eng-request", before, _sources_of(der), _der_source_uuids)
    # The write unpublished it in MISP. publish_der publishes an approval; a
    # request approved before, such as one moved to In Dev, is published here.
    if old_review_state == new_review_state == DER_REVIEW_APPROVED:
        publish_event(misp, uuid, f"DER {der_id} again after its change")
    return der


def set_der_review_state(uuid, state, reason=None):
    if state not in DER_REVIEW_STATES:
        raise ValueError(f"invalid DER review state: {state}")
    changes = {"review_state": state}
    if reason:
        changes["rejection_reason"] = reason
    if change_der(uuid, changes) is None:
        raise RuntimeError(f"DER event {uuid} not found")


def publish_der(uuid):
    set_der_review_state(uuid, DER_REVIEW_APPROVED)
    return publish_event(_misp(), uuid, f"DER {uuid}")


def reject_der(uuid, reason=""):
    set_der_review_state(uuid, DER_REVIEW_REJECTED, reason=reason)


def delete_der(uuid):
    der = _der_ns(_delete_record(uuid, "zsazsa-detection-eng-request", config.TAG_DETECTION_ENG, "DER"))
    _retag_product_sources("detection-eng-request", _sources_of(der), {}, _der_source_uuids)


# ── Daily Threat Briefing ────────────────────────────────────────────────────


_FEED_ENDINGS = (".xml", ".rss", ".atom", ".json", "/feed", "/rss")


def _is_feed(url: str) -> bool:
    """Whether a link is a feed rather than an article."""
    return url.lower().split("?")[0].rstrip("/").endswith(_FEED_ENDINGS)


def _article_link(links) -> str:
    """The last of these links that is not a feed: the scraper links the feed
    first, then the article."""
    articles = [v for v in links if v and not _is_feed(v)]
    return articles[-1] if articles else ""


def extract_source_url(event) -> str:
    """Return the article URL from a MISP scraper event's link attributes.

    Scraper events have the RSS feed URL first, then the article URL, so the
    last link that is not a feed is the article.
    """
    return _article_link([a.value for a in (getattr(event, "attributes", []) or []) if a.type in ("url", "link")])


def article_link(event) -> str:
    """The article of a scraper event, as extract_source_url finds it but from
    its link attributes only: a url attribute can be an indicator."""
    return _article_link([a.value for a in (getattr(event, "attributes", []) or []) if a.type == "link"])


def source_article_urls(uuids, hints=None) -> list:
    """The article URL of each of these source events, as article_link reads
    it from an event, without duplicates.

    Fetches the events from MISP; one that cannot be read is left out, and
    when none can, the answer is empty rather than an error.
    """
    if not uuids:
        return []
    try:
        events = fetch_source_events(list(uuids), dict(hints or {}), strict_source=bool(hints))
    except Exception as exc:
        logger.warning("Could not fetch source events for their article URLs: %s", exc)
        return []
    urls = [_article_link(event_link_attributes(ev)) for ev in events]
    return [url for url in dict.fromkeys(urls) if url]


BRIEFING_REVIEW_DRAFT = "draft"
BRIEFING_REVIEW_PUBLISHED = "published"
BRIEFING_REVIEW_REJECTED = "rejected"
BRIEFING_REVIEW_STATES = [BRIEFING_REVIEW_DRAFT, BRIEFING_REVIEW_PUBLISHED, BRIEFING_REVIEW_REJECTED]

_STORY_REPORT_PREFIX = "[story-"


def _briefing_obj(data):
    obj = _build_obj("zsazsa-daily-briefing")
    _oa(obj, "date", data.get("date"))
    _oa(obj, "title", data.get("title"))
    _oa(obj, "author", data.get("author"))
    _oa(obj, "tlp", data.get("tlp", "clear"))
    _oa(obj, "review-state", data.get("review_state", BRIEFING_REVIEW_DRAFT))
    _oa(obj, "rejection-reason", data.get("rejection_reason"))
    count = data["story_count"] if "story_count" in data else len(data.get("stories", []))
    _oa(obj, "story-count", str(count))
    _oa(obj, "escalations", data.get("escalations"))
    _oa(obj, "notes", data.get("notes"))
    _oa_json(obj, "also-seen", data.get("also_seen", []))
    _oa(obj, "detection-rules", data.get("detection_rules"))
    _oa_json(obj, "geographic-scope", data.get("geographic_scope", []))
    _oa_json(obj, "sectors", data.get("sectors", []))
    _oa_json(obj, "threat-actors", data.get("threat_actors", []))
    _oa_json(obj, "mitre-attack-techniques", data.get("mitre_attack_techniques", []))
    _oa_json(obj, "threat-types", data.get("threat_types", []))
    _oa_json(obj, "technology", data.get("technology", []))
    _oa_json(obj, "vendor", data.get("vendor", []))
    _oa_json(obj, "incident", data.get("incident", []))
    _oa_json(obj, "campaign", data.get("campaign", []))
    _oa(obj, "creator", data.get("creator"))
    _oa(obj, "approved-by", data.get("approved_by"))
    _oa(obj, "summary", data.get("summary"))
    # Only written when there is a summary for it to be about, and only when it
    # is true, so a briefing whose summary still matches its stories has no
    # attribute at all. Everything downstream can then trust the flag on its own.
    if data.get("summary") and data.get("summary_stale"):
        _oa(obj, "summary-stale", "true")
    return obj


# Everything the briefing object has, under the same name on the write dict
# _briefing_obj() takes and on the namespace _briefing_ns() reads back. Changing
# the object means changing all three, so publishing a briefing and the AI
# drafting job rebuild their write dict from this rather than listing the fields
# again.
BRIEFING_FIELDS = (
    "date", "title", "author", "tlp", "review_state", "story_count",
    "escalations", "notes", "also_seen", "detection_rules", "summary", "summary_stale",
    "geographic_scope", "sectors", "threat_actors", "mitre_attack_techniques",
    "threat_types", "technology", "vendor", "incident", "campaign",
    "creator", "approved_by", "rejection_reason",
)


def _briefing_ns(event):
    uuid = event.uuid
    obj = _get_obj(event, "zsazsa-daily-briefing")

    def g(rel):
        return _obj_attr(obj, rel) or ""

    stories = []
    for er in sorted(
        [r for r in live_reports(event)
         if (getattr(r, "name", "") or "").startswith(_STORY_REPORT_PREFIX)],
        key=lambda r: r.name,
    ):
        try:
            s = json.loads(getattr(er, "content", "") or "{}")
        except Exception:
            s = {}
        s["_report_id"] = er.id
        stories.append(SimpleNamespace(**s) if isinstance(s, dict) else s)

    return SimpleNamespace(
        id=uuid,
        uuid=uuid,
        misp_url=f"{config.MISP_WEBAPP_URL}/events/view/{uuid}",
        history_url=f"{config.MISP_WEBAPP_URL}/audit_logs/eventIndex/{uuid}",
        date=g("date"),
        title=g("title"),
        author=g("author"),
        tlp=g("tlp") or "clear",
        review_state=g("review-state") or BRIEFING_REVIEW_DRAFT,
        rejection_reason=g("rejection-reason"),
        story_count=int(g("story-count") or "0"),
        escalations=g("escalations"),
        notes=g("notes"),
        # The events the analyser left out over the cap, for an analyst to add back.
        also_seen=_json_list(_obj_attr(obj, "also-seen")),
        detection_rules=g("detection-rules"),
        geographic_scope=_json_list(_obj_attr(obj, "geographic-scope")),
        sectors=_json_list(_obj_attr(obj, "sectors")),
        threat_actors=_json_list(_obj_attr(obj, "threat-actors")),
        mitre_attack_techniques=_json_list(_obj_attr(obj, "mitre-attack-techniques")),
        threat_types=_json_list(_obj_attr(obj, "threat-types")),
        technology=_json_list(_obj_attr(obj, "technology")),
        vendor=_json_list(_obj_attr(obj, "vendor")),
        incident=_json_list(_obj_attr(obj, "incident")),
        campaign=_json_list(_obj_attr(obj, "campaign")),
        creator=g("creator"),
        approved_by=g("approved-by"),
        summary=g("summary"),
        # Set when a story was added, removed or rewritten after the summary was
        # written, so every view can say the summary no longer covers what is
        # underneath it.
        summary_stale=g("summary-stale") == "true",
        stories=stories,
        published=bool(getattr(event, "published", False)),
        published_at=_published_at(event),
        created_at=event.timestamp if getattr(event, "timestamp", None) else _parse_dt(event.date.isoformat() if event.date else None),
    )


_SCOPE_SUMMARY_FIELDS = [
    ("geographic_scope", "Geographic"),
    ("sectors", "Sector"),
    ("threat_actors", "Threat actor"),
    ("techniques", "Techniques"),
    ("threat_actor_types", "Threat actor type"),
    ("vendor", "Vendor"),
]


def briefing_scope_summary(stories):
    """Aggregate scope elements and threat actor types across briefing stories.

    Returns an ordered list of (field, label, [(value, count), ...]) tuples,
    counts sorted highest-first. Kept as a separate, structured function so the
    same counts can later feed graphs/statistics without re-parsing the stories.
    Values are as the stories hold them, techniques included: the briefing form
    has to match a chip back to the story it came from, and it is the `mitre`
    template filter that turns a bare id into its ATT&CK name for display.
    """
    summary = []
    for field, label in _SCOPE_SUMMARY_FIELDS:
        counter = Counter()
        for s in stories:
            value = s.get(field) if isinstance(s, dict) else getattr(s, field, None)
            items = value if isinstance(value, list) else ([value] if value else [])
            for item in items:
                if item:
                    counter[item] += 1
        if counter:
            summary.append((field, label,
                            sorted(counter.items(), key=lambda kv: (-kv[1], kv[0].lower()))))
    return summary


_STORY_TO_BRIEFING_SCOPE_FIELDS = [
    ("geographic_scope", "geographic_scope"),
    ("sectors", "sectors"),
    ("threat_actors", "threat_actors"),
    ("techniques", "mitre_attack_techniques"),
]


def briefing_story_scope_values(stories):
    """Collect, per briefing-level scope category, the values already present on the stories.

    Maps story-level field names onto the matching briefing-level field names
    (story "techniques" become briefing "mitre_attack_techniques") so the edit
    form can pre-select the corresponding galaxy items, deduplicated
    case-insensitively while keeping first-occurrence casing.
    """
    result = {}
    for story_field, briefing_field in _STORY_TO_BRIEFING_SCOPE_FIELDS:
        seen_lower = set()
        values = []
        for s in stories:
            value = s.get(story_field) if isinstance(s, dict) else getattr(s, story_field, None)
            items = value if isinstance(value, list) else ([value] if value else [])
            for item in items:
                key = (item or "").strip().lower()
                if key and key not in seen_lower:
                    seen_lower.add(key)
                    values.append(item.strip())
        result[briefing_field] = values
    return result


_COMBINED_SCOPE_FIELDS = [
    ("geographic_scope", "geographic_scope", "Geographic scope"),
    ("sectors", "sectors", "Sectors"),
    ("threat_actors", "threat_actors", "Threat actors"),
    ("techniques", "mitre_attack_techniques", "Techniques"),
    ("threat_actor_types", None, "Threat actor types"),
    (None, "threat_types", "Threat types"),
    (None, "technology", "Technology"),
    (None, "vendor", "Vendor"),
    (None, "incident", "Incident"),
    (None, "campaign", "Campaign"),
]


def briefing_combined_scope_summary(briefing):
    """Merge per-story scope occurrences with briefing-level scope additions into one summary.

    Returns an ordered list of (label, [(value, count), ...]) tuples, counts
    sorted highest-first, deduplicated case-insensitively across both sources
    so the same item (e.g. story-derived "china" and briefing-level "China")
    appears only once. Briefing-level casing wins on conflicts since those
    values are picked from the canonical galaxy lists.
    """
    summary = []
    for story_field, briefing_field, label in _COMBINED_SCOPE_FIELDS:
        counter = Counter()
        canonical = {}
        if story_field:
            for s in briefing.stories:
                value = s.get(story_field) if isinstance(s, dict) else getattr(s, story_field, None)
                items = value if isinstance(value, list) else ([value] if value else [])
                for item in items:
                    if item:
                        key = item.lower()
                        counter[key] += 1
                        canonical.setdefault(key, item)
        if briefing_field:
            for item in (getattr(briefing, briefing_field, None) or []):
                if not item:
                    continue
                key = item.lower()
                if key not in counter:
                    counter[key] = 1
                canonical[key] = item
        if counter:
            ranked = sorted(counter.items(), key=lambda kv: (-kv[1], kv[0]))
            values = [(canonical[key], count) for key, count in ranked]
            if story_field == "techniques":
                values = [(mitre_technique_label(v), count) for v, count in values]
            summary.append((label, values))
    return summary


# The scope categories a briefing story has, in the order every surface
# renders them: this markdown, the HTML e-mail and the story_scope template macro.
BRIEFING_STORY_SCOPE_FIELDS = [
    ("geographic_scope", "Geographic scope"),
    ("sectors", "Sector"),
    ("threat_actors", "Threat actor"),
    ("techniques", "Techniques"),
    ("threat_actor_types", "Threat actor type"),
]


def briefing_story_scope_rows(story):
    """Return the (label, values) pairs a story has scope for, empties dropped.

    Takes a story off a saved briefing, where _briefing_ns() has already turned
    it into a namespace. The compose form's story dicts would come back empty
    here; those go through briefing_scope_summary() instead.
    """
    rows = []
    for field, label in BRIEFING_STORY_SCOPE_FIELDS:
        values = getattr(story, field, None) or []
        if field == "techniques":
            values = mitre_technique_labels(values)
        if values:
            rows.append((label, values))
    return rows


def render_briefing_markdown(briefing, preview_url: str = ""):
    date_str = briefing.date or (briefing.created_at.strftime("%Y-%m-%d") if briefing.created_at else "unknown")
    lines = [
        f"# Daily threat briefing - {date_str}",
        "",
        f"**Prepared by:** {briefing.author or 'analyst'}",
        f"**Classification:** tlp:{briefing.tlp}",
        "",
        "---",
        "",
    ]
    if briefing.summary:
        lines.extend([
            "## Briefing summary",
            "",
            briefing.summary,
            "",
            "---",
            "",
        ])
    lines.extend([
        f"## Today's stories ({len(briefing.stories)} items)",
        "",
    ])
    for i, s in enumerate(briefing.stories, 1):
        title = getattr(s, "title", "") or f"Story {i}"
        content = getattr(s, "content", "") or ""
        source_url = getattr(s, "source_url", "") or ""
        lines.extend([
            f"### {i}. {title}",
            "",
            content,
            "",
            f"**Source:** {source_url or '-'}",
        ])
        for label, values in briefing_story_scope_rows(s):
            lines.append(f"**{label}:** {', '.join(values)}")
        reliability = getattr(s, "source_reliability", "") or ""
        credibility = getattr(s, "information_credibility", "") or ""
        if reliability or credibility:
            lines.append(
                f"**Admiralty scale:** source reliability {reliability or '-'}, "
                f"information credibility {credibility or '-'}"
            )
        cti_eval = getattr(s, "cti_evaluation", None) or {}
        if cti_eval:
            cti_str = ", ".join(f"{k}={v}" for k, v in cti_eval.items())
            lines.append(f"**CTI evaluation:** {cti_str}")
        lines.extend([
            "",
            "---",
            "",
        ])
    scope_summary = briefing_combined_scope_summary(briefing)
    if scope_summary:
        lines.extend(["## Scope summary", ""])
        for label, ranked in scope_summary:
            lines.append(f"**{label}:**")
            for value, count in ranked:
                if count > 1:
                    lines.append(f"- {value} ({count} occurrences)")
                else:
                    lines.append(f"- {value}")
            lines.append("")
        lines.extend(["---", ""])
    esc = briefing.escalations or "None today."
    lines.extend([
        "## Escalations",
        "",
        esc,
        "",
    ])
    if briefing.notes:
        lines.extend([
            "## Notes",
            "",
            briefing.notes,
        ])
    # getattr: a briefing saved before the field existed has no such attribute.
    if getattr(briefing, "detection_rules", ""):
        lines.extend([
            "",
            "## Detection rules",
            "",
            briefing.detection_rules,
        ])
    if preview_url:
        lines += ["", f"[Open briefing]({preview_url})"]
    return "\n".join(lines)


def _replace_reports(misp, event_uuid, stored, wanted, label):
    """Make the event's reports in ``stored`` read as ``wanted``, matched by name.

    An unchanged report is left alone and a changed one is edited in place.
    Each write is a request and an audit log entry on MISP, so deleting and
    adding every story on each save took a 73-story briefing ten seconds. A
    report no longer wanted is hard-deleted: a soft-deleted one stays on the
    event and would be read again as a story.
    """
    by_name, surplus = {}, []
    for report in stored:
        if report.name in by_name:
            surplus.append(report)
        else:
            by_name[report.name] = report
    for report in wanted:
        old = by_name.pop(report.name, None)
        if old is None:
            _check(misp.add_event_report(event_uuid, report), f"add {label} {report.name}")
        elif old.content != report.content:
            _check(misp.update_event_report(report, old.id), f"update {label} {report.name}")
    for old in surplus + list(by_name.values()):
        try:
            misp.delete_event_report(old.id, hard=True)
        except Exception as exc:
            logger.warning("delete %s %s failed: %s", label, old.id, exc)


def _briefing_story_report(index, story):
    from pymisp import MISPEventReport
    er = MISPEventReport()
    er.name = f"{_STORY_REPORT_PREFIX}{index:02d}]"
    er.content = json.dumps({
        "title": story.get("title", ""),
        "content": story.get("content", ""),
        "source_url": story.get("source_url", ""),
        "source_event_uuid": story.get("source_event_uuid", ""),
        "source_id": story.get("source_id", ""),
        "geographic_scope": story.get("geographic_scope", []),
        "sectors": story.get("sectors", []),
        "threat_actors": story.get("threat_actors", []),
        "techniques": story.get("techniques", []),
        "source_reliability": story.get("source_reliability", ""),
        "information_credibility": story.get("information_credibility", ""),
        "cti_evaluation": story.get("cti_evaluation", {}),
        "threat_actor_types": story.get("threat_actor_types", []),
        "vendor": story.get("vendor", []),
        # "ai" when a model wrote the text and nobody has touched it since,
        # "ai-edited" once an analyst has, empty when written by hand. The
        # compose form shows it as the state of each story.
        "drafted_by": story.get("drafted_by", ""),
        # The earlier story the analyser found this one tells again, for the
        # analyst; not delivered.
        "correlation": story.get("correlation", ""),
    })
    er.distribution = 0
    return er


def _briefing_report(briefing):
    """The whole briefing as one readable markdown report on its event.

    Not to be confused with the briefing's summary, which is the paragraph
    render_briefing_markdown() puts at the top of what this writes.
    """
    from pymisp import MISPEventReport
    er = MISPEventReport()
    er.name = f"briefing-{briefing.date or 'unknown'}"
    er.content = render_briefing_markdown(briefing)
    er.distribution = 0
    return er


def list_briefings(strict=False):
    events = _tagged_events(config.TAG_BRIEFING, strict)
    result = [_briefing_ns(e) for e in events]
    result.sort(key=lambda b: b.date or "", reverse=True)
    return result


def get_briefing(uuid):
    event = _zsazsa_event(uuid, "zsazsa-daily-briefing", config.TAG_BRIEFING)
    return None if event is None else _briefing_ns(event)


def create_briefing(data, creator=""):
    """Create a daily briefing; returns its UUID. ``creator`` as for an advisory."""
    misp = _misp()
    bdate = data.get("date") or datetime.now(timezone.utc).strftime("%Y-%m-%d")
    info = f"[zsazsa:briefing] Daily threat briefing {bdate}"
    extra = [f'tlp:{data.get("tlp", "clear")}', 'workflow:state="draft"']
    event = _make_event(info, extra_tags=extra)
    result = _add_event(misp, event, [config.TAG_BRIEFING], "briefing")
    uuid = _event_uuid(result)

    try:
        data["date"] = bdate
        data.setdefault("review_state", BRIEFING_REVIEW_DRAFT)
        data["creator"] = creator or misp_session.current_user_email()
        _check(misp.add_object(_event_ref(result), _briefing_obj(data)), "add briefing object")

        for i, story in enumerate(data.get("stories", []), 1):
            _check(misp.add_event_report(uuid, _briefing_story_report(i, story)), f"add briefing story {i}")

        refreshed = misp.get_event(uuid, pythonify=True)
        _check(misp.add_event_report(uuid, _briefing_report(_briefing_ns(refreshed))), "add briefing report")
    except Exception:
        _delete_unfinished(misp, uuid, "briefing")
        raise
    for story in data.get("stories", []):
        src = story.get("source_event_uuid", "")
        if src:
            _tag_scraper_event_as_product_source(
                src, "daily-briefing", source_id=story.get("source_id", ""))
    return uuid


# Updates, publishing and rejection each read the briefing, decide, and
# write it back. Two of them overlapping (the drafting job saving while an
# analyst publishes) would otherwise let the later write undo the earlier one.
# zsazsa runs as one process (INSTALL.md), so a process lock is enough.
_briefing_write_lock = threading.RLock()


class BriefingStateChanged(RuntimeError):
    """The briefing's review state moved on since the caller read it."""


def update_briefing(uuid, data, expected_state=None, opened=None):
    """Rewrite a briefing from ``data``.

    ``expected_state`` is the review state the caller based ``data`` on. When it
    is given and the stored briefing has moved on (published while the drafting
    job was waiting on the model), nothing is written and BriefingStateChanged
    is raised, so a stale copy cannot put a published briefing back to draft.

    ``opened`` is the briefing_digest of the briefing ``data`` was based on. When
    it is given and the stored briefing has another, nothing is written and
    ProductChanged is raised.
    """
    with _briefing_write_lock:
        return _update_briefing(uuid, data, expected_state, opened)


def briefing_stories(briefing):
    """The stories of a briefing as update_briefing takes them."""
    return [{name: value for name, value in (story if isinstance(story, dict) else vars(story)).items()
             if name != "_report_id"} for story in briefing.stories]


# What an edit of the briefing form leaves as it is stored.
_NOT_ON_BRIEFING_FORM = {"review_state", "story_count", "also_seen", "creator", "approved_by", "rejection_reason"}


def briefing_digest(briefing) -> str:
    return _form_digest([[getattr(briefing, field, None) for field in BRIEFING_FIELDS
                          if field not in _NOT_ON_BRIEFING_FORM], briefing_stories(briefing)])


def change_briefing(uuid, change, expected_state=None):
    """Change a briefing as it is stored now, for a caller that read it longer
    ago: ``change`` gets its fields, with the stories, and changes those it is
    about. What others saved since stays. ``expected_state`` is as for update_briefing."""
    with _briefing_write_lock:
        briefing = get_briefing(uuid)
        if briefing is None:
            raise RuntimeError(f"Briefing event {uuid} not found")
        data = {field: getattr(briefing, field) for field in BRIEFING_FIELDS}
        data["stories"] = briefing_stories(briefing)
        change(data)
        data["story_count"] = len(data["stories"])
        return update_briefing(uuid, data, expected_state=expected_state)


def _update_briefing(uuid, data, expected_state, opened):
    misp = _misp()
    event = _zsazsa_event(uuid, "zsazsa-daily-briefing", config.TAG_BRIEFING)
    if event is None:
        raise RuntimeError(f"Briefing event {uuid} not found")

    existing = _briefing_ns(event)
    if expected_state is not None and existing.review_state != expected_state:
        raise BriefingStateChanged(
            f"Briefing {uuid} is {existing.review_state or 'unset'} now, not {expected_state}")
    if opened is not None and briefing_digest(existing) != opened:
        raise ProductChanged(f"Briefing {uuid} was changed after it was opened")

    old = _get_obj(event, "zsazsa-daily-briefing")
    if old:
        data["creator"] = _obj_attr(old, "creator") or ""
        data.setdefault("approved_by", _obj_attr(old, "approved-by") or "")
        data.setdefault("rejection_reason", _obj_attr(old, "rejection-reason") or "")
    # The form does not post it. An event added back as a story leaves it.
    in_stories = set(_briefing_sources(data.get("stories", [])))
    data["also_seen"] = [seen for seen in data.get("also_seen", existing.also_seen)
                         if seen.get("source_event_uuid") not in in_stories]
    obj = _briefing_obj(data)
    _sync_object_attributes(misp, event, "zsazsa-daily-briefing", obj, "briefing")
    _sync_tlp_tag(misp, event, _obj_attr(obj, "tlp"))

    stored = live_reports(event)
    _replace_reports(misp, uuid, [r for r in stored if (r.name or "").startswith(_STORY_REPORT_PREFIX)],
                     [_briefing_story_report(i, story) for i, story in enumerate(data.get("stories", []), 1)],
                     "briefing story")

    refreshed = misp.get_event(uuid, pythonify=True)
    _replace_reports(misp, uuid, [r for r in stored if (r.name or "").startswith("briefing-")],
                     [_briefing_report(_briefing_ns(refreshed))], "briefing report")

    # Each story's source_id, so the tag goes to the MISP the story was collected from.
    # A story deleted from the briefing was turned down: left open, its event
    # would be proposed again by the next briefing that reads its date.
    _retag_product_sources("daily-briefing", _briefing_sources(existing.stories),
                           _briefing_sources(data.get("stories", [])), briefing_source_uuids,
                           reject_removed=True)
    return uuid


def publish_briefing(uuid):
    with _briefing_write_lock:
        return _publish_briefing(uuid)


def _publish_briefing(uuid):
    misp = _misp()
    event = _zsazsa_event(uuid, "zsazsa-daily-briefing", config.TAG_BRIEFING)
    if event is None:
        raise RuntimeError(f"Briefing event {uuid} not found")
    briefing = _briefing_ns(event)
    if briefing.review_state == BRIEFING_REVIEW_REJECTED:
        raise BriefingStateChanged("Rejected briefings cannot be published.")

    # The object is written whole, so everything it holds has to be kept;
    # only the review state and the approver change here.
    data = {field: getattr(briefing, field) for field in BRIEFING_FIELDS}
    data["review_state"] = BRIEFING_REVIEW_PUBLISHED
    data["approved_by"] = misp_session.current_user_email()
    _sync_object_attributes(misp, event, "zsazsa-daily-briefing", _briefing_obj(data), "briefing")
    tagger.set_workflow_state(misp, event, "complete")
    return publish_event(misp, uuid, f"briefing {uuid}")


def delete_briefing(uuid, expected_state=None):
    with _briefing_write_lock:
        briefing = _briefing_ns(_delete_record(
            uuid, "zsazsa-daily-briefing", config.TAG_BRIEFING, "briefing", expected_state=expected_state))
        # A draft deleted to be made again gives its events back to the analyser,
        # those under Also seen too; a rejected one keeps them out of later briefings.
        rejected = briefing.review_state == BRIEFING_REVIEW_REJECTED
        _retag_product_sources("daily-briefing", _briefing_sources(briefing.stories), {}, briefing_source_uuids,
                               reject_removed=rejected, read_again="" if rejected else "daily-briefing")
        if not rejected:
            for seen in briefing.also_seen:
                _read_again(seen.get("source_id", ""), seen["source_event_uuid"], "daily-briefing")


def reject_briefing(uuid, reason=""):
    with _briefing_write_lock:
        misp = _misp()
        event = _zsazsa_event(uuid, "zsazsa-daily-briefing", config.TAG_BRIEFING)
        if event is None:
            raise RuntimeError(f"Briefing event {uuid} not found")
        briefing = _briefing_ns(event)
        if briefing.review_state == BRIEFING_REVIEW_PUBLISHED:
            raise BriefingStateChanged("Published briefings cannot be rejected.")
        data = {field: getattr(briefing, field) for field in BRIEFING_FIELDS}
        data["review_state"] = BRIEFING_REVIEW_REJECTED
        data["rejection_reason"] = reason
        _sync_object_attributes(misp, event, "zsazsa-daily-briefing", _briefing_obj(data), "briefing")
        if not tagger.set_workflow_state(misp, event, "rejected"):
            raise RuntimeError(f"MISP refused the workflow state of briefing {uuid}; the log says why")


def scraper_existing_uuids(uuids):
    """Return subset of UUIDs that currently exist in scraper/analyser MISP.

    Callers read a UUID missing from the result as an event that is gone, so
    they check there is a scraper before calling, and a search MISP refuses
    raises: a blanket "none of these exist" would have them hide or delete the lot.
    """
    candidates = [u for u in set(uuids or []) if u]
    if not candidates:
        return set()

    misp = _scraper_misp()
    existing = set()
    chunk_size = 100

    for i in range(0, len(candidates), chunk_size):
        chunk = candidates[i:i + chunk_size]
        events = misp.search(uuid=chunk, metadata=True, pythonify=True)
        if isinstance(events, dict):
            # Not an answer: read as "gone", these events would be hidden from
            # the activity log, or their history purged.
            raise RuntimeError(f"scraper existence check failed: {events.get('errors') or events}")
        if not events:
            continue
        for e in events:
            ev_uuid = getattr(e, "uuid", None)
            if ev_uuid:
                existing.add(ev_uuid)

    return existing


# ── Scope preview against scraper collection ──────────────────────────────────

def _event_text(ev):
    parts = [ev.info or ""]
    for r in getattr(ev, "event_reports", []) or []:
        # A lookup lists other events: their titles are not this event's text.
        if (getattr(r, "name", "") or "").startswith(LOOKUP_REPORT_PREFIX):
            continue
        if getattr(r, "name", None):
            parts.append(r.name)
        if getattr(r, "content", None):
            parts.append(r.content)
    return " \n ".join(parts)


def preview_scope_matches(scope_terms, limit=200, max_results=50, timeframe_hours=None):
    """Return cached collection events matching scope terms.

    Whole-word-aware match (case-insensitive) over cached event fields, so a
    term like "gas" does not match inside "gasten". When ``timeframe_hours`` is
    set, only events whose MISP event date falls within that window are kept.
    Events set aside in data collection are left out.

    Every configured collection source counts, not just the scraper: an
    installation collecting from other MISP servers would otherwise get an empty
    preview whatever its scope said. ``limit`` is how far back to look in each
    of them.
    """
    from webapp import collection_cache
    from webapp import matching as _matching

    terms = []
    seen = set()
    for t in scope_terms or []:
        t = (t or "").strip()
        if not t or len(t) < 2:
            continue
        key = t.lower()
        if key in seen:
            continue
        seen.add(key)
        terms.append(t)

    if not terms:
        return []

    # Cache only, no live MISP call: this runs on every PIR detail page. One
    # query per source, because get_events() caps with a single SQL LIMIT, so
    # asking for them together would let a busy server fill the window and hide
    # the quiet ones entirely.
    events = []
    for source_id in collection_cache.cached_source_ids():
        events.extend(collection_cache.get_events([source_id], [], limit=limit))
    if not events:
        return []

    # Filter on the event date rather than the cache fetch time: the cache
    # worker rewrites fetched_at for every row on each refresh, so it does not
    # reflect how recent an event actually is.
    cutoff_date = None
    if timeframe_hours is not None:
        cutoff_date = (datetime.now() - timedelta(hours=float(timeframe_hours))).date()

    rows = []
    for e in events:
        if collection_cache.is_set_aside(e.get("tags") or []):
            continue
        if cutoff_date is not None:
            event_date = _parse_date(e.get("date"))
            if event_date is None or event_date < cutoff_date:
                continue

        text = " ".join([
            e.get("info") or "",
            e.get("org") or "",
            e.get("orgc") or "",
            " ".join(e.get("tags") or []),
            " ".join(e.get("galaxy_names") or []),
            " ".join(e.get("vulnerability_ids") or []),
        ])
        matched = [t for t in terms if _matching.term_in_text(t, text)]
        if not matched:
            continue
        rows.append({
            "uuid": e.get("uuid"),
            "id": e.get("id"),
            "source_id": e.get("source_id"),
            "info": e.get("info"),
            "date": e.get("date") or "",
            "tlp": collection_cache.event_tlp(e.get("tags") or []),
            "matched_terms": matched,
            "score": len(matched),
        })

    rows.sort(key=lambda r: (-r["score"], r["info"] or ""))
    return rows[:max_results]


# ── Threat Landscape Report ──────────────────────────────────────────────────

# ENISA's validation stage: an internal review, then the stakeholders' review,
# then a formal approval before the report goes out.
TLR_REVIEW_DRAFT = "draft"
TLR_REVIEW_INTERNAL = "internal-review"
TLR_REVIEW_STAKEHOLDER = "stakeholder-review"
TLR_REVIEW_APPROVED = "approved"
TLR_REVIEW_PUBLISHED = "published"
TLR_REVIEW_STATES = [TLR_REVIEW_DRAFT, TLR_REVIEW_INTERNAL, TLR_REVIEW_STAKEHOLDER,
                     TLR_REVIEW_APPROVED, TLR_REVIEW_PUBLISHED]
# Where a report can go from each state, other than publishing. A review can
# always send it back to draft.
TLR_NEXT_STATES = {
    TLR_REVIEW_DRAFT: [TLR_REVIEW_INTERNAL],
    TLR_REVIEW_INTERNAL: [TLR_REVIEW_STAKEHOLDER, TLR_REVIEW_DRAFT],
    TLR_REVIEW_STAKEHOLDER: [TLR_REVIEW_APPROVED, TLR_REVIEW_DRAFT],
    TLR_REVIEW_APPROVED: [TLR_REVIEW_DRAFT],
}
# Once approved, a report reads as it was signed off: changing it means sending
# it back to draft first.
TLR_LOCKED_STATES = (TLR_REVIEW_APPROVED, TLR_REVIEW_PUBLISHED)
# A report's workflow state in MISP: ongoing from review until it is published,
# as an alert or an advisory in review is.
_TLR_WORKFLOW_STATES = {
    TLR_REVIEW_DRAFT: "draft",
    TLR_REVIEW_INTERNAL: "ongoing",
    TLR_REVIEW_STAKEHOLDER: "ongoing",
    TLR_REVIEW_APPROVED: "ongoing",
    TLR_REVIEW_PUBLISHED: "complete",
}


# Form field, label and icon of the actor categories under trending threat actors.
# The MISP attribute is the field name with hyphens.
TLR_ACTOR_CATEGORIES = [
    ("actors_nation_state", "Nation state", "fa-landmark"),
    ("actors_cybercrime", "Cybercrime", "fa-sack-dollar"),
    ("actors_hacker_for_hire", "Hacker-for-hire", "fa-user-ninja"),
    ("actors_hacktivists", "Hacktivists", "fa-bullhorn"),
]


# The prime threats of ENISA's threat landscape.
ENISA_THREAT_TYPES = [
    "Ransomware",
    "Malware",
    "Social engineering",
    "Threats against data",
    "Threats against availability",
    "Information manipulation and interference",
    "Supply chain attacks",
]


# ENISA's prime threats and the exploitation of vulnerabilities, which CERT-EU
# counts as an initial access vector of its own: the threat types while
# Settings has none of its own.
DEFAULT_THREAT_TYPES = ENISA_THREAT_TYPES + ["Vulnerability exploitation"]


def tlr_threat_types() -> list:
    """The threat types a threat landscape entry, section or imported story is picked from."""
    return list(getattr(config, "THREAT_LANDSCAPE_THREAT_TYPES", None) or DEFAULT_THREAT_TYPES)


# The cti-evaluation scale, lowest first, on which events and campaign sources
# are rated too.
TLR_RELEVANCE = LEVELS
# Reports rated high, medium and low before; medium reads as moderate.
_TLR_OLD_RELEVANCE = {"medium": "moderate"}

# An entry is one source in a landscape's dataset, with the landscape's own
# assessment of it. The MISP attribute is the field name with hyphens. The TLP,
# the CVEs and the imported threat report (report_uuid) are the source's own,
# as it was when it was added; entries added before they were kept have none.
TLR_ENTRY_FIELDS = ("event_uuid", "source_id", "event_info", "event_date", "tlp", "report_uuid", "relevance",
                    "source_reliability", "information_credibility", "threat_type", "note",
                    "affected_assets", "impact", "motivation", "mitigation", "incident")
# What an entry's incident holds when an analyst decided the source stands alone.
TLR_INCIDENT_ALONE = "-"
# The questions ENISA asks of every incident besides who, where and how.
TLR_ENTRY_QUESTIONS = (("affected_assets", "Affected assets"), ("impact", "Impact"),
                       ("motivation", "Motivation"), ("mitigation", "Mitigation"))
TLR_ENTRY_LISTS = ("sectors", "geographic_scope", "threat_actors", "techniques")


def _tlr_entry_obj(entry):
    obj = _build_obj("zsazsa-tlr-entry")
    for key in TLR_ENTRY_FIELDS:
        _oa(obj, key.replace("_", "-"), entry.get(key))
    for key in TLR_ENTRY_LISTS:
        _oa_json(obj, key.replace("_", "-"), entry.get(key))
    _oa_json(obj, "cves", entry.get("cves"))
    _oa(obj, "excluded", "yes" if entry.get("excluded") else "")
    _oa(obj, "no-classification", "yes" if entry.get("no_classification") else "")
    return obj


def _tlr_entry(obj):
    entry = {key: _obj_attr(obj, key.replace("_", "-")) or "" for key in TLR_ENTRY_FIELDS}
    entry.update({key: _json_list(_obj_attr(obj, key.replace("_", "-"))) for key in TLR_ENTRY_LISTS})
    entry["cves"] = _json_list(_obj_attr(obj, "cves"))
    entry["excluded"] = _obj_attr(obj, "excluded") == "yes"
    entry["no_classification"] = _obj_attr(obj, "no-classification") == "yes"
    entry["relevance"] = _TLR_OLD_RELEVANCE.get(entry["relevance"], entry["relevance"])
    return entry


def _tlr_entry_objs(event):
    return [o for o in event.objects if o.name == "zsazsa-tlr-entry" and not getattr(o, "deleted", False)]


# The direction of a report, after the first stage of ENISA's method: why it is
# written, for whom, the period and scope it covers, and the PIRs it answers.
# Without scope sectors or geography a report covers the whole organisation.
TLR_DIRECTION_FIELDS = ("purpose", "audience_level", "period_start", "period_end", "methodology")
TLR_DIRECTION_LISTS = ("scope_sectors", "scope_geography", "linked_pir_uuids")

# The fields of one threat assessment. A report holds any number, stored
# together as a JSON list.
TLR_SECTION_FIELDS = ("threat_type", "title", "findings", "confidence", "key_drivers",
                      "alternative_hypotheses", "recommendations")
# The written parts of a threat assessment, in reading order, with their headings.
TLR_SECTION_TEXTS = (("findings", "Findings"), ("key_drivers", "Key drivers"),
                     ("alternative_hypotheses", "Alternative hypotheses"),
                     ("recommendations", "Recommendations"))
# A key judgement, the bottom line management reads first: what the analyst
# judges, how confident they are, and what it means for the organisation.
TLR_JUDGEMENT_FIELDS = ("judgement", "confidence", "implication")
# What the threat ranking of a report lists: its threat types and its most
# frequent threat actors.
TLR_RANKING_KINDS = ("threat type", "threat actor")
# The figures the PDF and the mail of a report show, unless the analyst left
# one out. A report records the ones left out, so one saved before shows all.
TLR_FIGURES = (("threat_types", "Sources per threat type"), ("months", "Sources per month"),
               ("sectors", "Sectors most named"), ("techniques", "ATT&CK techniques most seen"))
# The parts of a report "Draft with AI" fills, by their form field. The report
# records which of them the AI drafted, for its methodology to say so.
TLR_AI_SECTIONS = {
    "executive_summary": "executive summary", "key_judgements": "key judgements", "top_threats": "top threats",
    "trending_actors": "trending threat actors", "key_incidents": "key incidents",
    "recommendations": "recommendations", "outlook": "outlook",
}


def _tlr_obj(data):
    obj = _build_obj("zsazsa-threat-landscape-report")
    _oa(obj, "tlr-id", data.get("tlr_id"))
    _oa(obj, "title", data.get("title"))
    _oa(obj, "reporting-period", data.get("reporting_period"))
    _oa(obj, "tlp", data.get("tlp", "amber"))
    _oa(obj, "author", data.get("author"))
    _oa(obj, "audience", data.get("audience"))
    _oa(obj, "top-threats", data.get("top_threats"))
    _oa(obj, "trending-actors", data.get("trending_actors"))
    for key, _label, _icon in TLR_ACTOR_CATEGORIES:
        _oa(obj, key.replace("_", "-"), data.get(key))
    _oa(obj, "key-incidents", data.get("key_incidents"))
    _oa(obj, "recommendations", data.get("recommendations"))
    _oa(obj, "outlook", data.get("outlook"))
    _oa(obj, "executive-summary", data.get("executive_summary"))
    _oa_json(obj, "key-judgements", data.get("key_judgements"))
    _oa_json(obj, "ai-drafted", data.get("ai_drafted"))
    _oa_json(obj, "threat-ranking", data.get("threat_ranking"))
    _oa_json(obj, "hidden-figures", data.get("hidden_figures"))
    for key in TLR_DIRECTION_FIELDS:
        _oa(obj, key.replace("_", "-"), data.get(key))
    for key in TLR_DIRECTION_LISTS:
        _oa_json(obj, key.replace("_", "-"), data.get(key))
    _oa_json(obj, "threat-sections", data.get("threat_sections"))
    _oa_json(obj, "review-log", data.get("review_log"))
    _oa_json(obj, "corrections", data.get("corrections"))
    _oa(obj, "review-state", data.get("review_state", TLR_REVIEW_DRAFT))
    _oa(obj, "creator", data.get("creator"))
    _oa(obj, "approved-by", data.get("approved_by"))
    return obj


def _tlr_ns(event):
    uuid = event.uuid
    obj = _get_obj(event, "zsazsa-threat-landscape-report")

    def g(rel):
        return _obj_attr(obj, rel) or ""

    return SimpleNamespace(
        id=uuid,
        uuid=uuid,
        misp_url=f"{config.MISP_WEBAPP_URL}/events/view/{uuid}",
        tlr_id=g("tlr-id"),
        title=g("title"),
        reporting_period=g("reporting-period"),
        tlp=g("tlp") or "amber",
        author=g("author"),
        audience=", ".join(_audience_roles(g("audience"))),
        top_threats=g("top-threats"),
        trending_actors=g("trending-actors"),
        **{key: g(key.replace("_", "-")) for key, _label, _icon in TLR_ACTOR_CATEGORIES},
        key_incidents=g("key-incidents"),
        recommendations=g("recommendations"),
        outlook=g("outlook"),
        executive_summary=g("executive-summary"),
        key_judgements=_json_list(g("key-judgements")),
        ai_drafted=_json_list(g("ai-drafted")),
        threat_ranking=_json_list(g("threat-ranking")),
        hidden_figures=_json_list(g("hidden-figures")),
        **{key: g(key.replace("_", "-")) for key in TLR_DIRECTION_FIELDS},
        **{key: _json_list(g(key.replace("_", "-"))) for key in TLR_DIRECTION_LISTS},
        threat_sections=_json_list(g("threat-sections")),
        review_log=_json_list(g("review-log")),
        corrections=_json_list(g("corrections")),
        review_state=g("review-state") or TLR_REVIEW_DRAFT,
        creator=g("creator"),
        approved_by=g("approved-by"),
        published=bool(getattr(event, "published", False)),
        created_at=_parse_dt(event.date.isoformat() if event.date else None),
        entries=sorted((SimpleNamespace(uuid=o.uuid, **_tlr_entry(o)) for o in _tlr_entry_objs(event)),
                       key=lambda e: e.event_date, reverse=True),
    )


# What an incident takes from the first of its sources that has it.
_INCIDENT_FIRST = ("threat_type", "source_reliability", "information_credibility", "impact", "affected_assets")


def tlr_incidents(entries) -> list:
    """The incidents among the entries left in the analysis, which the counts
    of a report are of: the sources an analyst grouped as one incident merged,
    every other source on its own.

    An incident has the date, title, collection source and imported threat
    report of its earliest source, the highest relevance of its sources, the
    first threat type, Admiralty rating, impact and affected assets one of
    them has, and every sector, place, actor, technique and CVE any of them
    names. ``events`` is how many sources report it, and ``source_ids`` the
    collection sources they come from.
    """
    groups = {}
    for e in entries:
        if not e.excluded:
            key = e.incident if e.incident and e.incident != TLR_INCIDENT_ALONE else e.event_uuid
            groups.setdefault(key, []).append(e)
    incidents = []
    for members in groups.values():
        members.sort(key=lambda e: e.event_date or "9999")
        relevance = max((m.relevance for m in members if m.relevance in TLR_RELEVANCE),
                        key=TLR_RELEVANCE.index, default="")
        lead = members[0]
        incidents.append(SimpleNamespace(
            event_uuid=lead.event_uuid, event_info=lead.event_info, event_date=lead.event_date,
            source_id=lead.source_id, report_uuid=lead.report_uuid, relevance=relevance,
            **{key: next((getattr(m, key) for m in members if getattr(m, key)), "") for key in _INCIDENT_FIRST},
            **{key: list(dict.fromkeys(v for m in members for v in getattr(m, key)))
               for key in TLR_ENTRY_LISTS + ("cves",)},
            events=len(members), event_uuids=[m.event_uuid for m in members],
            source_ids=list(dict.fromkeys(m.source_id for m in members))))
    return incidents



def tlr_annex(tlr):
    """The dataset behind a report, as (label, value) rows for its annex.

    ENISA has every landscape say what it was built from: how many sources,
    from which collection sources, over which dates, and how they were rated.
    """
    included = [e for e in tlr.entries if not e.excluded]
    if not included:
        return []

    def mix(values):
        return ", ".join(f"{value} ({count})" for value, count in Counter(values).most_common())

    dates = sorted(e.event_date for e in included if e.event_date)
    incidents = len(tlr_incidents(included))
    rows = [
        ("Sources", f"{len(included)} in the analysis, {len(tlr.entries) - len(included)} left out"),
        ("Duplicates", f"counted once, so the sources count as {incidents}"
         if incidents < len(included) else ""),
        ("Source dates", f"{dates[0]} to {dates[-1]}" if dates else ""),
        ("Collection sources", mix(e.source_id or "unknown" for e in included)),
        ("Relevance", mix(e.relevance.replace("-", " ") or "not rated" for e in included)),
        ("Source reliability", mix(e.source_reliability or "not rated" for e in included)),
        ("Information credibility", mix(e.information_credibility or "not rated" for e in included)),
    ]
    return [(label, value) for label, value in rows if value]


def render_tlr_markdown(tlr, linked_pirs=(), preview_url="", ranking=(), vulnerabilities=None, own=(), charts=None,
                        previous=None):
    """The report as Markdown, for the mail and Mattermost channels. ``ranking``,
    ``vulnerabilities`` and ``own``, the incidents that hit the organisation
    itself, are as the report page shows them; ``charts`` are the figures, as
    lists, but those the analyst left out, beside ``previous``, the report
    they are compared with.

    The metadata rows run without a break under the title, so the e-mail
    renderer lifts them into its meta grid, and the order follows the PDF.
    """
    scope = tlr.scope_sectors + tlr.scope_geography
    period = f"{tlr.period_start or '…'} to {tlr.period_end or '…'}" if tlr.period_start or tlr.period_end else ""
    meta = [
        ("ID", tlr.tlr_id),
        ("Date", (tlr.created_at or datetime.now(timezone.utc)).strftime("%Y-%m-%d")),
        ("Author", tlr.author),
        ("Classification", f"TLP:{(tlr.tlp or 'amber').upper()}"),
        ("Reporting period", tlr.reporting_period),
        ("Period", period),
        ("Audience", tlr.audience),
        ("Audience level", tlr.audience_level),
        ("Scope", ", ".join(scope) if scope else "the whole organisation"),
        ("Answers", ", ".join(p.pir_id for p in linked_pirs)),
    ]
    lines = [f"# {tlr.title or tlr.tlr_id}", ""]
    lines += [f"**{label}:** {value}" for label, value in meta if value]
    lines += ["", "---", ""]
    labels = {value: label for value, label, _help in ESTIMATIVE_CONFIDENCE}
    if tlr.executive_summary or tlr.key_judgements:
        lines += ["## Executive summary", ""]
        if tlr.executive_summary:
            lines += [nest_headings(tlr.executive_summary), ""]
        for kj in tlr.key_judgements:
            confidence = f" ({labels.get(kj.get('confidence'), kj.get('confidence'))} confidence)" \
                if kj.get("confidence") else ""
            implication = f" *What it means for us:* {kj['implication']}" if kj.get("implication") else ""
            lines.append(f"- **{(kj.get('judgement') or '').rstrip('.')}**{confidence}.{implication}")
        lines.append("")
    if ranking:
        lines += ["## Threat ranking", ""]
        for r in ranking:
            change = f", {r['previous']} before" if r["previous"] is not None else ""
            high = f", {r['high']} of high relevance" if r["high"] else ""
            rationale = f" {r['rationale']}" if r["rationale"] else ""
            lines.append(f"- **{r['name']}** ({r['kind']}): "
                         f"{r['incidents']} source{'s' if r['incidents'] != 1 else ''}{high}{change}.{rationale}")
        lines.append("")
    figures = [(label, charts[key]) for key, label in TLR_FIGURES
               if charts and charts.get(key) and key not in tlr.hidden_figures]
    if figures:
        lines += ["## In figures", ""]
        if previous is not None:
            lines += [f"In brackets, the count in {previous.tlr_id}.", ""]

        def figure(row):
            before = row[2] if len(row) > 2 else None
            return f"{row[0]} {row[1]}" + (f" ({before})" if before is not None else "")

        for label, rows in figures:
            lines += [f"**{label}:** {', '.join(figure(row) for row in rows)}", ""]
    if own:
        lines += ["## What hit us", "", f"{len(own)} of the sources hit the organisation itself.", ""]
        for i in own:
            facts = ", ".join(fact for fact in (i.threat_type, f"{i.relevance.replace('-', ' ')} relevance" if i.relevance else "") if fact)
            impact = f" {i.impact}" if i.impact else ""
            lines.append(f"- {i.event_date}: **{i.event_info or '(untitled)'}**{f' ({facts})' if facts else ''}.{impact}")
        lines.append("")
    if vulnerabilities:
        v = vulnerabilities
        lines += ["## Vulnerabilities", "",
                  f"{v['cves']} CVE{'s' if v['cves'] != 1 else ''} in the period, {v['exploited']} of them exploited, "
                  f"{v['ours']} in products the organisation runs; {v['advisories']} vulnerability "
                  f"advisor{'y' if v['advisories'] == 1 else 'ies'}.", ""]
        for r in v["rows"][:10]:
            facts = [fact for fact in (r["product"], f"CVSS {r['cvss']}" if r["cvss"] else "", r["exploitation"],
                                       "in our assets" if r["ours"] else "",
                                       r["vea"].vea_id if r["vea"] else "") if fact]
            lines.append(f"- **{r['cve']}**{': ' + ', '.join(facts) if facts else ''}")
        lines.append("")
    if tlr.purpose:
        lines += ["## Purpose", "", nest_headings(tlr.purpose), ""]
    if tlr.top_threats:
        lines += ["## Top threats", "", nest_headings(tlr.top_threats), ""]

    for section in tlr.threat_sections:
        lines += [f"## {section.get('title') or section.get('threat_type') or 'Threat assessment'}", ""]
        facts = [f"**Threat type:** {section['threat_type']}"] if section.get("threat_type") else []
        if section.get("confidence"):
            facts.append(f"**Confidence:** {labels.get(section['confidence'], section['confidence'])}")
        if facts:
            lines += [" | ".join(facts), ""]
        for key, heading in TLR_SECTION_TEXTS:
            if section.get(key):
                lines += [f"### {heading}", "", nest_headings(section[key], levels=3), ""]

    categories = [f"### {label}\n\n{nest_headings(getattr(tlr, key, ''), levels=3)}"
                  for key, label, _icon in TLR_ACTOR_CATEGORIES if getattr(tlr, key, "")]
    actors = "\n\n".join(([nest_headings(tlr.trending_actors)] if tlr.trending_actors else []) + categories)
    sections = [
        ("Trending threat actors", actors),
        ("Key incidents", nest_headings(tlr.key_incidents)),
        ("Recommendations", nest_headings(tlr.recommendations)),
        ("Outlook", nest_headings(tlr.outlook)),
        ("Methodology and limitations", nest_headings(tlr.methodology)),
        ("Dataset", "\n".join(f"- **{label}:** {value}" for label, value in tlr_annex(tlr))),
        ("Corrections", "\n".join(f"- {c['date']}: {c['text']}" for c in tlr.corrections)),
    ]
    for heading, content in sections:
        if content:
            lines += [f"## {heading}", "", content, ""]
    if preview_url:
        lines += [f"[Open report]({preview_url})", ""]
    return "\n".join(lines)


def list_tlrs():
    misp = _misp()
    events = _search_all(misp, tags=[config.TAG_TLR], pythonify=True)
    if not events or isinstance(events, dict):
        return []
    result = [_tlr_ns(e) for e in events]
    result.sort(key=lambda t: t.tlr_id or "", reverse=True)
    return result


def get_tlr(uuid):
    event = _zsazsa_event(uuid, "zsazsa-threat-landscape-report", config.TAG_TLR)
    return None if event is None else _tlr_ns(event)


def create_tlr(data):
    misp = _misp()
    data["tlr_id"] = _reserve_sequence_id(misp, config.TAG_TLR, "TLR", data.get("tlr_id"))
    info = f"[zsazsa:tlr] {data['tlr_id']}: {data.get('title', '')}"
    extra = [f'tlp:{data.get("tlp", "amber")}', 'workflow:state="draft"']
    event = _make_event(info, extra_tags=extra)
    data.setdefault("review_state", TLR_REVIEW_DRAFT)
    data["creator"] = misp_session.current_user_email()
    return _add_record(misp, event, config.TAG_TLR, _tlr_obj(data), "TLR")


def _tlr_event(uuid):
    event = _zsazsa_event(uuid, "zsazsa-threat-landscape-report", config.TAG_TLR)
    if event is None:
        raise RuntimeError(f"TLR event {uuid} not found")
    return event


def update_tlr(uuid, data):
    misp = _misp()
    event = _tlr_event(uuid)
    old = _get_obj(event, "zsazsa-threat-landscape-report")
    if old:
        data["creator"] = _obj_attr(old, "creator") or ""
        data.setdefault("approved_by", _obj_attr(old, "approved-by") or "")
        # Kept by the report itself, not by the form.
        data.setdefault("review_log", _json_list(_obj_attr(old, "review-log")))
        data.setdefault("corrections", _json_list(_obj_attr(old, "corrections")))
    # In place, as for the other records: deleting the object and adding a new
    # one left a report with no content at all whenever the add failed.
    obj = _tlr_obj(data)
    _sync_object_attributes(misp, event, "zsazsa-threat-landscape-report", obj, "TLR")
    info = f"[zsazsa:tlr] {data.get('tlr_id', '')}: {data.get('title', '')}"
    _check(misp.update_event({"Event": {"id": event.id, "info": info}}), "rename the TLR")
    _sync_tlp_tag(misp, event, _obj_attr(obj, "tlp"))
    return uuid


def _rewrite_tlr(misp, event, changes):
    """Store the report with some of its fields changed, keeping everything else it holds."""
    data = {**vars(_tlr_ns(event)), **changes}
    _sync_object_attributes(misp, event, "zsazsa-threat-landscape-report", _tlr_obj(data), "TLR")


def _move_tlr(misp, event, state, comment):
    tlr = _tlr_ns(event)
    step = {"date": date.today().isoformat(), "by": misp_session.current_user_email(),
            "from": tlr.review_state, "to": state, "comment": comment}
    changes = {"review_state": state, "review_log": tlr.review_log + [step]}
    # Approval names who signed off; sending the report back to draft withdraws it.
    if state == TLR_REVIEW_APPROVED:
        changes["approved_by"] = step["by"]
    elif state == TLR_REVIEW_DRAFT:
        changes["approved_by"] = ""
    _rewrite_tlr(misp, event, changes)
    tagger.set_workflow_state(misp, event, _TLR_WORKFLOW_STATES[state])


def set_tlr_tlp(uuid, tlp):
    misp = _misp()
    event = _tlr_event(uuid)
    _rewrite_tlr(misp, event, {"tlp": tlp})
    _sync_tlp_tag(misp, event, tlp)


def set_tlr_state(uuid, state, comment=""):
    """Move a report through its review, logging who moved it, when and why."""
    _move_tlr(_misp(), _tlr_event(uuid), state, comment)


def add_tlr_correction(uuid, text):
    """Add a dated correction to a published report and publish it again."""
    misp = _misp()
    event = _tlr_event(uuid)
    correction = {"date": date.today().isoformat(), "by": misp_session.current_user_email(), "text": text}
    _rewrite_tlr(misp, event, {"corrections": _tlr_ns(event).corrections + [correction]})
    return publish_event(misp, event, f"threat landscape report {uuid}")


def publish_tlr(uuid):
    misp = _misp()
    event = _tlr_event(uuid)
    _move_tlr(misp, event, TLR_REVIEW_PUBLISHED, "")
    return publish_event(misp, event, f"threat landscape report {uuid}")


def delete_tlr(uuid):
    _delete_record(uuid, "zsazsa-threat-landscape-report", config.TAG_TLR, "TLR")


# Two writes to the entries of a report at once, such as two adds of the same
# source, would each miss what the other did.
_tlr_entries_lock = threading.Lock()


def _tlr_open_event(uuid):
    """The report's event, refused once it is approved: what was signed off stays as it was."""
    event = _tlr_event(uuid)
    if _obj_attr(_get_obj(event, "zsazsa-threat-landscape-report"), "review-state") in TLR_LOCKED_STATES:
        raise RuntimeError("it is approved; send it back to draft first")
    return event


def add_tlr_entries(uuid, entries):
    """Add sources to a landscape's dataset, skipping any it holds already.

    Returns how many were added.
    """
    with _tlr_entries_lock:
        misp = _misp()
        event = _tlr_open_event(uuid)
        held = {_obj_attr(o, "event-uuid") for o in _tlr_entry_objs(event)}
        added = 0
        for entry in entries:
            if entry["event_uuid"] in held:
                continue
            _check(misp.add_object(_event_ref(event), _tlr_entry_obj(entry)), "add TLR entry")
            held.add(entry["event_uuid"])
            added += 1
    return added


def update_tlr_entries(uuid, changes):
    """Save the triage of a landscape's entries.

    changes maps an entry's object UUID to the fields the analyst set. An entry
    left as it was is not written, so a save of a long table costs a call per
    entry changed rather than per entry.
    """
    with _tlr_entries_lock:
        misp = _misp()
        for obj in _tlr_entry_objs(_tlr_open_event(uuid)):
            if obj.uuid not in changes:
                continue
            current = _tlr_entry(obj)
            wanted = {**current, **changes[obj.uuid]}
            if wanted != current:
                _update_object(misp, obj, _tlr_entry_obj(wanted), "TLR entry")


def remove_tlr_entries(uuid, entry_uuids):
    """Take sources out of a landscape's dataset, passing over those it does
    not hold. Returns how many were removed."""
    with _tlr_entries_lock:
        misp = _misp()
        objs = [o for o in _tlr_entry_objs(_tlr_open_event(uuid)) if o.uuid in entry_uuids]
        for obj in objs:
            _check(misp.delete_object(obj.uuid), "remove TLR entry")
    return len(objs)


def find_products_using_source(src_uuid: str) -> list:
    """Return all products (briefings, FIAs, VEAs, landscape reports, campaigns) that reference src_uuid as a source event."""
    results = []
    try:
        for b in list_briefings():
            for s in (b.stories or []):
                if getattr(s, "source_event_uuid", "") == src_uuid:
                    results.append({
                        "type": "daily-briefing",
                        "uuid": b.uuid,
                        "title": b.title or f"Daily briefing {b.date}",
                        "date": b.date or "",
                    })
                    break
    except Exception as exc:
        logger.warning("find_products_using_source briefings failed: %s", exc)
    try:
        for f in list_fias():
            uuids = []
            for value in getattr(f, "source_event_uuids", []) or []:
                uid = _extract_uuid(value)
                if uid:
                    uuids.append(uid)
            if src_uuid in uuids:
                results.append({
                    "type": "flash-intel",
                    "uuid": f.uuid,
                    "title": f.title or f"Flash Intel {f.fia_id}",
                    "date": (f.created_at.strftime("%Y-%m-%d") if f.created_at else ""),
                })
    except Exception as exc:
        logger.warning("find_products_using_source FIAs failed: %s", exc)
    try:
        for v in list_veas():
            if getattr(v, "source_event_uuid", "") == src_uuid:
                results.append({
                    "type": "vea",
                    "uuid": v.uuid,
                    "title": v.title or f"VEA {v.vea_id}",
                    "date": (v.created_at.strftime("%Y-%m-%d") if v.created_at else ""),
                })
    except Exception as exc:
        logger.warning("find_products_using_source VEAs failed: %s", exc)
    try:
        for t in list_tlrs():
            if any(e.event_uuid == src_uuid for e in t.entries):
                results.append({
                    "type": "threat-landscape",
                    "uuid": t.uuid,
                    "title": t.title or f"Threat landscape {t.tlr_id}",
                    "date": (t.created_at.strftime("%Y-%m-%d") if t.created_at else ""),
                })
    except Exception as exc:
        logger.warning("find_products_using_source TLRs failed: %s", exc)
    try:
        from webapp import campaigns

        for c in campaigns.list_campaigns():
            if any(s.event_uuid == src_uuid for s in c.sources):
                results.append({
                    "type": "campaign",
                    "uuid": c.uuid,
                    "title": c.title or f"Campaign {c.cp_id}",
                    "date": (c.created_at.strftime("%Y-%m-%d") if c.created_at else ""),
                })
    except Exception as exc:
        logger.warning("find_products_using_source campaigns failed: %s", exc)
    return results
