"""Helpers the product wizards share, mostly for parsing and normalising MISP
source event references."""

import re
from urllib.parse import urlparse

from flask import jsonify

import config as _cfg
from core.vuln_lookup import CVE_RE
from webapp import collection_cache, misp_store

_UUID_RE = re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b")


def extract_uuid(value: str) -> str:
    text = (value or "").strip()
    if not text:
        return ""
    match = _UUID_RE.search(text)
    return match.group(0).lower() if match else ""


def source_id_from_event_ref(event_ref: str) -> str:
    raw = (event_ref or "").strip()
    if not raw.startswith(("http://", "https://")):
        return ""
    try:
        host = (urlparse(raw).hostname or "").lower()
    except (TypeError, ValueError):
        return ""
    if not host:
        return ""

    try:
        scraper_host = (urlparse(_cfg.MISP_URL).hostname or "").lower()
    except (TypeError, ValueError):
        scraper_host = ""
    if scraper_host and host == scraper_host:
        return "scraper"

    for server in getattr(_cfg, "MISP_SERVERS", []) or []:
        source_id = (server.get("id") or server.get("label") or "").strip()
        source_url = (server.get("url") or "").strip()
        if not source_id or not source_url:
            continue
        try:
            server_host = (urlparse(source_url).hostname or "").lower()
        except (TypeError, ValueError):
            server_host = ""
        if server_host and host == server_host:
            return source_id

    try:
        webapp_host = (urlparse(_cfg.MISP_WEBAPP_URL).hostname or "").lower()
    except (TypeError, ValueError):
        webapp_host = ""
    if webapp_host and host == webapp_host:
        return "webapp"

    return ""


def normalise_source_event_rows(event_refs: list[str], server_hints: list[str]) -> tuple[list[str], dict[str, str]]:
    source_uuids = []
    source_hints = {}
    seen = set()
    for index, raw in enumerate(event_refs or []):
        uuid = extract_uuid(raw)
        if not uuid:
            continue
        if uuid not in seen:
            seen.add(uuid)
            source_uuids.append(uuid)
        source_id = (server_hints[index] or "").strip() if index < len(server_hints or []) else ""
        if not source_id:
            source_id = source_id_from_event_ref(raw)
        if source_id and not source_hints.get(uuid):
            source_hints[uuid] = source_id
    return source_uuids, source_hints


def parse_source_tokens(tokens: list[str]) -> tuple[list[str], dict[str, str], list[tuple[str, str]]]:
    """Parse "<uuid-or-url>[|<source_id>]" tokens from URL or multi-select forms.

    Returns deduplicated UUIDs, a UUID->source_id hint map (URL host inferred when no
    explicit hint), and the original (uuid, source_id) pairs in input order.
    """
    source_uuids = []
    source_hints = {}
    source_pairs = []
    seen = set()
    for raw in tokens or []:
        token = (raw or "").strip()
        if not token:
            continue
        ref, _, sid = token.partition("|")
        source_id = sid.strip()
        if not source_id:
            source_id = source_id_from_event_ref(ref)
        uuid = extract_uuid(ref)
        if not uuid:
            continue
        if uuid not in seen:
            seen.add(uuid)
            source_uuids.append(uuid)
        if source_id and not source_hints.get(uuid):
            source_hints[uuid] = source_id
        source_pairs.append((uuid, source_id))
    return source_uuids, source_hints, source_pairs


def linked_pir_uuid(product):
    """The PIR a draft is linked to, whether it came from MISP or from the form.

    A wizard is rendered from a namespace when a product is opened and from the
    posted form dict when validation sends it back, so both have to answer.
    """
    if isinstance(product, dict):
        return product.get("linked_pir_uuid") or ""
    return getattr(product, "linked_pir_uuid", "") or ""


def _product_source_events(product):
    """The product's source-event UUIDs and their server hints."""
    uuids = list(getattr(product, "source_event_uuids", []) or [])
    if not uuids and getattr(product, "source_event_uuid", ""):
        uuids = [product.source_event_uuid]
    return [u for u in uuids if u], dict(getattr(product, "source_event_hints", {}) or {})


def stored_source_pairs(product):
    """The (uuid, source id) of each source event stored on the product, for
    queueing them; one without a recorded source is the scraper's."""
    uuids, hints = _product_source_events(product)
    return [(uuid, hints.get(uuid) or "scraper") for uuid in uuids]


def source_event_urls_only(product):
    """Source-event references built from config alone, without reading MISP.

    List views show one row per product, so resolving each product's events would
    mean a MISP round trip per row. They get the event URLs and nothing else.
    """
    uuids, hints = _product_source_events(product)
    return [
        {"url": url, "info": "", "date": "", "orgc": "", "source_label": "", "links": []}
        for url in misp_store.source_event_urls(uuids, hints)
    ]


def product_source_events(product):
    """The product's source events as fetch_source_events() returns them.

    This reads MISP, so it is for single-product views. Pass the result to
    source_event_references() when the page shows both.
    """
    uuids, hints = _product_source_events(product)
    if not uuids:
        return []
    return misp_store.fetch_source_events(uuids, hints, strict_source=bool(hints))


def source_event_references(product, events=None):
    """Enriched references for a product's source MISP events.

    Returns a list of dicts with keys: url, info, date, orgc, source_label, links.
    The url points at the server each event was collected from; `links` holds the
    event's link-typed attributes (the article or advisory it was built from),
    which belong in the product's reference list as well. Falls back to a bare URL
    when the event metadata cannot be fetched.

    This reads MISP, so it is for single-product views. Use
    source_event_urls_only() in lists. ``events`` is what product_source_events()
    returned, for a page that already has them.
    """
    uuids, hints = _product_source_events(product)
    if not uuids:
        return []
    if events is None:
        events = misp_store.fetch_source_events(uuids, hints, strict_source=bool(hints))
    events_by_uuid = {ev.get("uuid"): ev for ev in events}
    refs = []
    for uid in uuids:
        ev = events_by_uuid.get(uid)
        if ev:
            base = (ev.get("source_url") or _cfg.MISP_WEBAPP_URL).rstrip("/")
            refs.append({
                "url": f"{base}/events/view/{uid}",
                "info": ev.get("info", ""),
                "date": ev.get("date", ""),
                "orgc": ev.get("orgc", ""),
                "source_label": ev.get("source_label", ""),
                "links": misp_store.event_link_attributes(ev),
            })
        else:
            refs.append({
                "url": f"{_cfg.MISP_WEBAPP_URL.rstrip('/')}/events/view/{uid}",
                "info": "", "date": "", "orgc": "", "source_label": "", "links": [],
            })
    return refs


def flattened_references(external_references: list[str] | None, source_event_refs: list[dict] | None) -> list[dict]:
    """Return a de-duplicated, display-ready reference list.

    Output shape: [{"url", "info", "date", "orgc", "kind"}], where kind is
    "external", "source-link", or "source-event". Only web addresses are kept:
    each is a link on the product's page and in its PDF, and a link from
    another organisation's event can be anything, javascript: included.
    """
    seen = set()
    out = []

    for url in external_references or []:
        value = (url or "").strip()
        if not value.startswith(("https://", "http://")) or value in seen:
            continue
        seen.add(value)
        out.append({"url": value, "info": "", "date": "", "orgc": "", "kind": "external"})

    for ref in source_event_refs or []:
        for link in ref.get("links", []) or []:
            value = (link or "").strip()
            if not value.startswith(("https://", "http://")) or value in seen:
                continue
            seen.add(value)
            out.append({"url": value, "info": "", "date": "", "orgc": "", "kind": "source-link"})

        event_url = (ref.get("url") or "").strip()
        if not event_url.startswith(("https://", "http://")) or event_url in seen:
            continue
        seen.add(event_url)
        out.append({
            "url": event_url,
            "info": ref.get("info", "") or "",
            "date": ref.get("date", "") or "",
            "orgc": ref.get("orgc", "") or "",
            "kind": "source-event",
        })

    return out


def source_tag_values(source_events, *prefixes):
    """What follows one of the prefixes in the source events' tags, unquoted
    and each value once: the clusters of a galaxy, for instance."""
    values = []
    for ev in source_events:
        for tag in ev.get("tags", []):
            for prefix in prefixes:
                if tag.startswith(prefix):
                    value = tag[len(prefix):].strip().strip('"')
                    if value and value not in values:
                        values.append(value)
                    break
    return values


def source_event_cves(source_uuids, source_events):
    """The vulnerability IDs of the source events, each once: those of their
    vulnerability attributes, then the CVEs named in their titles. Failing
    those, the ones the collection cache has, which also covers an event that
    could not be fetched. An attribute can hold a GHSA or vendor ID as well."""

    def _all_attrs(ev):
        attrs = list(ev.get("attributes", []))
        for obj in ev.get("objects", []):
            attrs.extend(obj.get("attributes", []))
        return attrs

    cve_ids = list(dict.fromkeys(
        a["value"].strip()
        for ev in source_events
        for a in _all_attrs(ev)
        if a.get("type") == "vulnerability" and a.get("value", "").strip()
    ))

    for ev in source_events:
        for m in CVE_RE.findall(ev.get("info", "")):
            cve = m.upper()
            if cve not in cve_ids:
                cve_ids.append(cve)

    if not cve_ids:
        for row in collection_cache.get_events_by_uuids(source_uuids):
            for vid in row.get("vulnerability_ids", []):
                if vid and vid not in cve_ids:
                    cve_ids.append(vid)
    return cve_ids


def source_tlp(event):
    """Use the same classification as Data collection for the wizard's string tags."""
    return collection_cache.event_tlp([tag.strip() for tag in event.get("tags", [])])


def lookup_source_event_meta(request_args, *, include_tlp=False):
    """Shared handler body for the /source-event-meta AJAX endpoint."""
    event_ref = (request_args.get("event") or request_args.get("uuid") or "").strip()
    uuid = extract_uuid(event_ref)
    if not uuid:
        return jsonify({"ok": False, "error": "event URL or UUID is required"}), 400
    source_id = (request_args.get("server") or "").strip() or source_id_from_event_ref(event_ref)
    hints = {uuid: source_id} if source_id else None
    events = misp_store.fetch_source_events([uuid], hints, strict_source=bool(source_id))
    if not events:
        return jsonify({"ok": False, "error": "Event not found", "uuid": uuid}), 404
    ev = events[0]
    return jsonify({
        **({"tlp": source_tlp(ev)} if include_tlp else {}),
        "ok": True,
        "uuid": uuid,
        "source_id": ev.get("source_id", ""),
        "source_label": ev.get("source_label", ""),
        "info": ev.get("info", ""),
        "orgc": ev.get("orgc", ""),
        "date": ev.get("date", ""),
    })
