"""Reading the sources of a campaign profile, and what is made from their text.

An article or event is added with what the collection cache knows of it. A
background job then reads the event itself, for its indicators, its CVEs, the
dates of its activity and its tags. A second job has the AI draft the parts
of the profile the analyst ticks, a third has it propose context and moments
that are in no tag, each with the sentence it was read from, for the analyst to
take or dismiss. A part the analyst changes while the model is busy is kept.
"""

import logging
import re
import threading
from datetime import date, datetime, timedelta
from urllib.parse import urlsplit

import config
from analyser import llm, relevance
from core import article_extract
from core.vuln_lookup import CVE_RE, lookup_cve
from webapp import article_events, campaign_overview, campaigns, collection_cache, job_store, matching, misp_store
from webapp.campaign_overview import PARTS, RELEVANCE, element_key

logger = logging.getLogger(__name__)

READ_ACTION, DRAFT_ACTION, PROPOSE_ACTION = "campaign-read", "campaign-draft", "campaign-propose"
ACTIONS = (READ_ACTION, DRAFT_ACTION, PROPOSE_ACTION)

# The most indicators taken from one source. A feed kept as one event can have
# a hundred thousand, which is no longer evidence for a campaign.
MAX_INDICATORS = 5000
_MAX_OBSERVED = 200
# What the model reads of all sources together, in characters.
_AI_CHARS = 45_000

# The attributes that are indicators whether to_ids is on or not. Any other
# type is one when its to_ids is on.
_INDICATOR_TYPES = set(campaign_overview.TYPE_GROUP) | {"ja3-fingerprint-md5", "jarm-fingerprint", "mutex", "btc",
                                                         "regkey", "user-agent", "x509-fingerprint-sha1"}
_NEVER_INDICATORS = {"vulnerability", "link", "text", "comment", "other", "attachment", "malware-sample"}

_MONTHS = {name: i + 1 for i, name in enumerate(
    ("jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"))}
_MONTH = r"(jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)[a-z]*\.?"
_DATES = (re.compile(r"\b(?P<y>20\d{2})-(?P<m>\d{2})-(?P<d>\d{2})\b"),
          re.compile(rf"\b(?P<mon>{_MONTH})\s+(?P<d>\d{{1,2}})(?:st|nd|rd|th)?,?\s+(?P<y>20\d{{2}})\b", re.IGNORECASE),
          re.compile(rf"\b(?P<d>\d{{1,2}})(?:st|nd|rd|th)?\s+(?P<mon>{_MONTH}),?\s+(?P<y>20\d{{2}})\b", re.IGNORECASE))
# A byline is a short block: a date in a longer one is part of the story.
_BYLINE_CHARS = 120

_start_lock = threading.Lock()


# ── What the collection cache knows ──────────────────────────────────────────

def from_cache(events) -> tuple:
    """The (uuid, source id) pairs as sources of a campaign, with what the
    collection cache has of them, and the ones Data collection does not list."""
    labels = collection_cache.source_labels()
    cached = {(row["uuid"], row["source_id"]): row
              for row in collection_cache.get_events_by_uuids([uuid for uuid, _ in events])}
    found, unknown = {}, []
    for uuid, source_id in events:
        row = cached.get((uuid, source_id))
        if row is None:
            unknown.append(uuid or "an event")
            continue
        ratings = misp_store.context_from_tags(row["tags"])
        rated = ratings["cti_evaluation"].get("relevance", "")
        found.setdefault(uuid, {
            "event_uuid": uuid, "source_id": source_id,
            "source_label": collection_cache.source_label(source_id, labels), "title": row["info"] or "",
            "event_date": row["date"] or "", "tlp": collection_cache.event_tlp(row["tags"]),
            "source_reliability": ratings["source_reliability"],
            "information_credibility": ratings["information_credibility"],
            "relevance": rated if rated in RELEVANCE else "",
            "context": campaign_overview.context_from_tags(row["tags"]),
            "cves": _cves(row.get("vulnerability_ids") or []),
        })
    return list(found.values()), unknown


def _cves(values) -> list:
    return list(dict.fromkeys(v.upper() for v in values if CVE_RE.fullmatch(v or "")))


# ── Reading an event ─────────────────────────────────────────────────────────

def article_blocks(event) -> list:
    """The blocks of the event's article, without the page around it."""
    article = collection_cache.article_report(getattr(event, "event_reports", []) or [])
    if article is None:
        return []
    blocks = article_extract.cut(article.content)
    article_extract.mark_furniture(blocks, event.info or "")
    return blocks


def published_on(blocks, collected: str) -> str:
    """The date an article names in its byline, or "". Not one after the day
    it was collected, nor more than a year before."""
    latest = campaign_overview.parse_day(collected) or date.today()
    for block in blocks[:40]:
        if len(block["text"]) > _BYLINE_CHARS:
            continue
        for pattern in _DATES:
            for match in pattern.finditer(block["text"]):
                parts = match.groupdict()
                month = int(parts["m"]) if parts.get("m") else _MONTHS[parts["mon"][:3].lower()]
                try:
                    day = date(int(parts["y"]), month, int(parts["d"]))
                except ValueError:
                    continue
                if latest - timedelta(days=366) <= day <= latest + timedelta(days=1):
                    return day.isoformat()
    return ""


def _attributes(event) -> list:
    return [a for a in collection_cache._all_attributes(event) if not getattr(a, "deleted", False)]


def _clusters_on(items) -> dict:
    """The uuid of each galaxy cluster on these events and attributes, by its tag."""
    return {c.tag_name: c.uuid for item in items for g in getattr(item, "galaxies", []) or [] for c in g.clusters
            if getattr(c, "tag_name", "") and getattr(c, "uuid", "")}


def _attribute_rows(event, url, same_misp=True) -> list:
    """The indicators among the attributes of an event, not the article's own
    address. ``same_misp`` is off for an event that is not on the MISP of the
    source, whose attributes cannot be found there."""
    rows = []
    for a in _attributes(event):
        value, to_ids = str(getattr(a, "value", "") or "").strip(), bool(getattr(a, "to_ids", False))
        if not value or value == url or a.type in _NEVER_INDICATORS or not (to_ids or a.type in _INDICATOR_TYPES):
            continue
        rows.append({"type": a.type, "value": value, "to_ids": to_ids, "origin": "attribute",
                     "uuid": str(getattr(a, "uuid", "") or "") if same_misp else "",
                     "comment": " ".join((getattr(a, "comment", "") or "").split())[:200]})
    return rows


def _article_rows(blocks, url) -> list:
    """The indicators in the article's own text, as Data collection counts
    them: not an IP address written plainly, often a version number, nor the
    site the article is on."""
    host = _host(url)
    rows = []
    for c in article_extract.candidates(blocks):
        if c["kind"] == "cve" or c["furniture"] or (c["kind"] == "ip" and c["written"] == c["value"]):
            continue
        address = {"url": c["value"], "domain": f"//{c['value']}"}.get(c["kind"])
        if host and address and _host(address) == host:
            continue
        first = next(b for b in blocks if b["id"] == c["blocks"][0])["text"]
        rows.append({"type": article_extract.ATTRIBUTE_TYPES[c["kind"]][0], "value": c["value"], "to_ids": False,
                     "origin": "article", "comment": first[:200] if first != c["written"] else ""})
    return rows


def _host(url: str) -> str:
    try:
        return (urlsplit(url or "").hostname or "").lower().removeprefix("www.")
    except ValueError:
        return ""


def _observed(event) -> list:
    """The first and last seen dates of the event's attributes and objects."""
    spans = set()
    for item in [*_attributes(event), *(getattr(event, "objects", []) or [])]:
        first, last = getattr(item, "first_seen", None), getattr(item, "last_seen", None)
        if first or last:
            spans.add(tuple(d.date().isoformat() if isinstance(d, datetime) else str(d)[:10]
                            for d in (first or last, last or first)))
    return [list(span) for span in sorted(spans)[:_MAX_OBSERVED]]


def _text_rows(blocks, url, known) -> list:
    """The indicators in the article that are no attribute yet, and on no warninglist."""
    rows = [r for r in _article_rows(blocks, url) if r["value"].lower() not in known]
    hits = article_events._warninglist_hits(misp_store._misp(), [r["value"] for r in rows])
    return [r for r in rows if r["value"] not in hits]


def read_event(event, is_misp: bool, extraction=None) -> tuple:
    """What a source brings, as the fields of a campaign source, and its
    indicators. ``is_misp`` is set for an event of another MISP server, whose
    date is the day it was reported; ``extraction`` is the MISP event an
    analyst extracted the article to, whose elements count as the article's."""
    tags = [t.name for t in getattr(event, "tags", []) or []]
    url = misp_store.article_link(event) or ("" if is_misp else misp_store.extract_source_url(event))
    url = url if url.lower().startswith(("http://", "https://")) else ""
    blocks = article_blocks(event)
    text = "\n".join(b["text"] for b in blocks if not b["furniture"])
    events = [event] if extraction is None else [event, extraction]
    tagged = [item for e in events for item in (e, *_attributes(e))]
    context = campaign_overview.context_from_tags(t.name for item in tagged for t in getattr(item, "tags", []) or [])
    clusters = _clusters_on(tagged)
    context = [{**c, "uuid": clusters[c["tag"]]} if c["tag"] in clusters else c for c in context]
    rows = [r for e in events for r in _attribute_rows(e, url, e is event or not is_misp and _drafts_beside_articles())]
    rows += _text_rows(blocks, url, {r["value"].lower() for r in rows})
    # Those with to_ids on first: of a value that is there twice the first one
    # stays, and of more than MAX_INDICATORS the last ones go.
    found = {}
    for r in sorted(rows, key=lambda r: not r["to_ids"]):
        found.setdefault((r["type"], r["value"]), r)
    rows = list(found.values())
    ratings = misp_store.context_from_tags(tags)
    published = str(event.date or "") if is_misp else published_on(blocks, str(event.date or ""))
    cves = [a.value for e in events for a in _attributes(e) if a.type == "vulnerability"] + CVE_RE.findall(
        f"{event.info or ''}\n{text}")
    org = getattr(getattr(event, "orgc", None) or getattr(event, "Orgc", None), "name", "") or ""
    return {
        "title": event.info or "", "event_date": str(event.date or ""), "published_date": published,
        "published_origin": ("event" if is_misp else "text") if published else "", "url": url,
        "publisher": org if is_misp else _host(url) or org, "tlp": collection_cache.event_tlp(tags),
        "source_reliability": ratings["source_reliability"],
        "information_credibility": ratings["information_credibility"],
        "context": context, "cves": _cves([c.strip() for c in cves]),
        "observed": _observed(event), "indicator_count": min(len(rows), MAX_INDICATORS),
        "capped": len(rows) > MAX_INDICATORS, "read_at": campaigns.now(), "read_error": "",
    }, rows[:MAX_INDICATORS]


def _drafts_beside_articles() -> bool:
    """Whether the events articles are extracted to are on the MISP of the articles."""
    return misp_store.misp_address(getattr(config, "MISP_URL", "")) == misp_store.misp_address(config.MISP_WEBAPP_URL)


def _fetch(source):
    """The event of a source from the MISP it came from, whether that is
    another server, or the reason it could not be read."""
    from webapp.routes.data_collection import _connect_source, _find_source

    configured = _find_source(source.source_id)
    misp, why = _connect_source(configured)
    if misp is None:
        return None, False, why
    event = misp_store._try_fetch_event(misp, source.event_uuid)
    if event is None:
        return None, False, "MISP does not return the event"
    misp_store.note_misp_version(misp_store.misp_address(configured["url"]), misp)
    return event, configured["kind"] == "misp", ""


def _extraction(event_uuid):
    listed = collection_cache.get_extractions().get(event_uuid)
    return misp_store._try_fetch_event(misp_store._misp(), listed["draft"]) if listed else None


def read_sources(campaign_uuid: str, event_uuids=None, log=lambda message: None) -> str:
    """Read sources of a campaign from MISP and store what they bring, and
    those added while this runs: only one job at a time works on a campaign."""
    campaign = campaigns.get_campaign(campaign_uuid)
    if campaign is None:
        raise campaigns.CampaignError("This campaign profile is no longer in MISP.")
    waiting = [s for s in campaign.sources if event_uuids is None or s.event_uuid in event_uuids]
    done, failed = set(), 0
    while waiting:
        changes, rows = _read_each(waiting, log)
        # Stored first, as it refuses a campaign that was approved or deleted
        # meanwhile, whose indicators have to stay as they are.
        campaign = campaigns.update_sources(campaign_uuid, changes, {"cve_details": _cve_details(campaign, changes)})
        for source in campaign.sources:
            if source.event_uuid in rows:
                collection_cache.set_campaign_indicators(campaign_uuid, source.event_uuid, rows[source.event_uuid])
        done |= set(changes)
        failed += len(changes) - len(rows)
        waiting = [s for s in campaign.sources if not s.read_at and s.event_uuid not in done]
    read = len(done) - failed
    return f"{read} source{'s' if read != 1 else ''} read" + (f", {failed} could not be read" if failed else "")


def _read_each(sources, log) -> tuple:
    """What each source brings, as the changes to it and its indicators, by the
    uuid of its event. One that cannot be read keeps what was stored, and says
    why."""
    changes, rows = {}, {}
    for source in sources:
        log(f"Reading {source.title or source.event_uuid}")
        try:
            event, is_misp, why = _fetch(source)
            if event is None:
                raise campaigns.CampaignError(why)
            read, found = read_event(event, is_misp, _extraction(source.event_uuid))
        except Exception as exc:
            logger.warning("campaigns: could not read source %s: %s", source.event_uuid, exc)
            changes[source.event_uuid] = {"read_error": str(exc)[:300]}
            continue
        changes[source.event_uuid], rows[source.event_uuid] = read, found
    return changes, rows


def _cve_details(campaign, changes) -> dict:
    """What is known of the CVEs of a campaign, with those just read."""
    details = dict(campaign.cve_details)
    for cve in {c for read in changes.values() for c in read.get("cves", [])} - set(details):
        info = lookup_cve(cve)
        if info:
            details[cve] = {"title": info.get("title") or "", "cvss": info.get("cvss_score") or "",
                            "severity": info.get("cvss_severity") or "", "kev": bool(info.get("cisa_kev")),
                            "exploit": info.get("exploit_availability") or ""}
    return details


# ── Background jobs ──────────────────────────────────────────────────────────

def running_job(campaign_uuid: str):
    """The job working on a campaign, if there is one."""
    return next((job for action in ACTIONS if (job := job_store.in_flight_for(campaign_uuid, action))), None)


def start(action: str, campaign, work, label: str, entity: str = "") -> dict:
    """Run ``work(log)`` on a background thread. One job at a time works on a
    campaign: the one running is returned when there is one. A job that does not
    change the profile gives the ``entity`` it has to itself instead."""
    with _start_lock:
        running = job_store.in_flight_for(entity, action) if entity else running_job(campaign.uuid)
        if running is not None:
            return running
        job = job_store.create_job(action, label=f"{campaign.cp_id}: {label}")
        job_store.update_job(job["id"], entity=entity or campaign.uuid)
    threading.Thread(target=_run, args=(job["id"], work), daemon=True, name=job_store.thread_name(job["id"])).start()
    return job


def _run(job_id, work):
    def log(message):
        job_store.update_job(job_id, status="running", message=message)

    try:
        log("Started")
        with job_store.heartbeat(job_id, "Working"):
            message = work(log)
    except Exception as exc:
        if not isinstance(exc, campaigns.CampaignError):
            logger.exception("campaigns: job %s failed", job_id)
        job_store.update_job(job_id, status="failed", message=str(exc), error=str(exc))
        return
    job_store.update_job(job_id, status="completed", message=message, result={"message": message})


def start_reading(campaign, event_uuids=None) -> dict:
    return start(READ_ACTION, campaign, lambda log: read_sources(campaign.uuid, event_uuids, log),
                 "reading the sources")


# ── What the AI makes of the text ────────────────────────────────────────────

def _weight(source) -> int:
    """A source's relevance as a number, 1 for very low to 5 for very high. One
    that is not rated counts as moderate."""
    return RELEVANCE.index(source.relevance) + 1 if source.relevance in RELEVANCE else 3


def source_texts(campaign, numbers=None, log=lambda message: None) -> list:
    """The text of the sources the model reads, as (source, text), the ones
    rated most relevant first. They share _AI_CHARS by relevance, so a very
    relevant source is cut short later than one of little relevance, and what a
    short source leaves goes to the ones after it."""
    chosen = [s for s in campaign.sources if numbers is None or s.number in numbers]
    chosen.sort(key=lambda s: (-_weight(s), s.number))
    texts, left = [], _AI_CHARS
    for i, source in enumerate(chosen):
        log(f"Reading {source.title or source.event_uuid}")
        event, _is_misp, why = _fetch(source)
        if event is None:
            logger.warning("campaigns: source %s has no text for the AI: %s", source.event_uuid, why)
            continue
        blocks = [b["text"] for b in article_blocks(event) if not b["furniture"]]
        text = "\n".join(blocks) or misp_store.format_event_attributes_text(event)
        share = left * _weight(source) // sum(_weight(s) for s in chosen[i:])
        text = text[:max(1000, share)]
        if text.strip():
            texts.append((source, text))
            left = max(0, left - len(text))
    return texts


def _material(texts) -> str:
    return "\n\n".join(
        f"Source [{s.number}]: {s.title}\nPublished by: {s.publisher or s.source_label}\n"
        f"Date: {s.published_date or s.event_date}\n"
        f"Relevance to the campaign: {(s.relevance or 'not rated').replace('-', ' ')}\n\n{text}"
        for s, text in texts)


def _organisation() -> str:
    """What the model is told of the organisation: its focus points and the
    questions of its active PIRs. The sources know nothing of either."""
    lines = [f"{name}: {', '.join(values)}" for name, values in llm.configured_focus_points().items() if values]
    pirs, _girs = matching.get_requirements()
    lines += [f"{p.pir_id}: {p.question}" for p in pirs[:20] if getattr(p, "question", "")]
    return "\n".join(lines)


_CITE = re.compile(r"\s?\[(\d{1,3})\]")


def _checked_text(value, numbers) -> str:
    """A drafted part without citations of sources that do not exist."""
    if isinstance(value, list):
        value = "\n".join(f"- {v}" for v in value)
    if not isinstance(value, str):
        return ""
    return _CITE.sub(lambda m: m.group(0) if int(m.group(1)) in numbers else "", value).strip()


def draft_parts(campaign_uuid: str, numbers, fields, log=lambda message: None) -> str:
    """Have the AI draft the named parts of the profile from the numbered
    sources, all of them for None. A part that has text is written again."""
    campaign = campaigns.get_campaign(campaign_uuid)
    if campaign is None:
        raise campaigns.CampaignError("This campaign profile is no longer in MISP.")
    wanted = [field for field, _label in PARTS if field in fields]
    if not wanted:
        raise campaigns.CampaignError("Tick the parts to write.")
    texts = source_texts(campaign, numbers, log)
    if not texts:
        raise campaigns.CampaignError("None of the sources has text to draft from.")
    log("The model writes the draft")
    elements = {campaign_overview.KIND_LABELS[kind]: [f"{e['code']} {e['name']}".strip() for e in group]
                for kind, group in campaign_overview.context(campaign).items() if group}
    answer = llm.draft_campaign(campaign.title, wanted, elements, _organisation(), _material(texts))
    read = {s.number for s, _text in texts}
    drafted = {field: text for field in wanted if (text := _checked_text(answer.get(field), read))}
    if not drafted:
        raise campaigns.CampaignError("The model's answer could not be used. Try again; the log says what it answered.")

    def fill(now):
        # What an analyst wrote while the model was busy stays.
        for field in [f for f in drafted if getattr(now, f) != getattr(campaign, f)]:
            del drafted[field]
        return {**drafted, "ai_sections": list(dict.fromkeys([*now.ai_sections, *drafted])),
                "ai_edited": [f for f in now.ai_edited if f not in drafted]}

    campaigns.change(campaign_uuid, fill, report=True)
    if not drafted:
        return "Every part was changed while the model was busy, so nothing of its draft was kept."
    labels = dict(PARTS)
    return f"Drafted: {', '.join(labels[f].lower() for f in drafted)}. Check each part before you submit it."


def _plain(text) -> str:
    return re.sub(r"\W+", " ", str(text or "").lower()).strip()


def check_proposals(answer, campaign, texts) -> list:
    """What holds of the model's proposals and is not in the campaign yet, nor
    left out of it by the analyst."""
    by_number = {s.number: _plain(text) for s, text in texts}
    has = {e["key"] for group in campaign_overview.context(campaign).values() for e in group} | set(campaign.left_out)
    moments = {(m["start"], _plain(m["text"])) for m in campaign.moments}
    found = []
    for raw in _listed(answer, "elements"):
        element = _checked_element(raw, _evidence(raw, by_number))
        key = element and element_key(element["kind"], element["value"])
        if key and key not in has:
            has.add(key)
            found.append(element)
    for raw in _listed(answer, "moments"):
        moment = _checked_moment(raw, _evidence(raw, by_number))
        key = moment and (moment["start"], _plain(moment["text"]))
        if key and key not in moments:
            moments.add(key)
            found.append(moment)
    return found


def _listed(answer, name) -> list:
    items = answer.get(name)
    return [i for i in items if isinstance(i, dict)] if isinstance(items, list) else []


def _evidence(raw, by_number) -> dict | None:
    """The source a proposal names and the sentence it quotes, when that
    sentence is in that source."""
    # A model gives the number as 1, "1" or "[1]".
    number = article_extract._int(str(raw.get("source")).strip(" []"))
    quote = article_extract._text(raw.get("quote"), 400)
    return {"source": number, "quote": quote} if relevance._quoted(_plain(quote), by_number.get(number, "")) else None


def _checked_element(raw, evidence) -> dict | None:
    """A context element, with its galaxy cluster when there is one. The name
    has to be in the sentence, but for what the model reads from its meaning: a
    sector, and a technique, whose id has to be one ATT&CK has."""
    kind, value = str(raw.get("kind")), article_extract._text(raw.get("value"), 120)
    if evidence is None or not value or kind not in campaign_overview.KIND_LABELS:
        return None
    hit = galaxy_hit(kind, value)
    if kind == "technique" and hit is None:
        return None
    if kind not in ("technique", "sector") and not relevance._names(_plain(evidence["quote"]), [_plain(value)]):
        return None
    value, tag = hit or (value, "")
    return {"what": "element", "kind": kind, "value": value, "tag": tag, **evidence}


def _checked_moment(raw, evidence) -> dict | None:
    first, last = (article_extract._text(raw.get(key), 10) for key in ("start", "end"))
    text = article_extract._text(raw.get("text"), 300)
    start, end = campaign_overview.parse_day(first), campaign_overview.parse_day(last or first, end=True)
    if evidence is None or not text or not start or not end or not start <= end or start > date.today():
        return None
    return {"what": "moment", "start": first, "end": last, "text": text, **evidence}


# The galaxies of an element, as the article extraction groups them.
_GALAXY_KEYS = {"malware": "malware", "actor": "actors", "sector": "sectors", "geography": "countries"}


def _clusters(kind: str) -> dict:
    """The galaxy clusters an element of this kind can be, as (value, tag) by
    the key elements are compared by."""
    galaxies = ((misp_store.GALAXY_MITRE_ATTACK,) if kind == "technique"
                else article_events.CHECKED_AGAINST.get(_GALAXY_KEYS.get(kind), ()))
    found = {}
    for galaxy in galaxies:
        for value, tag in misp_store._galaxy_tag_map(galaxy).items():
            found.setdefault(element_key(kind, value), (campaign_overview.without_mitre_id(value), tag))
    return found


def galaxy_hit(kind: str, value: str) -> tuple | None:
    """The (value, tag) of the galaxy cluster a name is, or None. "Lumma
    stealer" is found as "Lumma" too."""
    clusters = _clusters(kind)
    return clusters.get(element_key(kind, value)) or article_extract._find(
        article_extract.galaxy_index(dict(clusters.values())), [value])


def cluster_uuid(kind: str, tag: str) -> str:
    """The uuid of the cluster a tag stands for, "" when zsazsa's galaxies do
    not have it."""
    _clusters(kind)
    return misp_store._cluster_uuids.get(tag, "")


def cluster_name(uuid: str) -> str:
    """The name of the cluster with this uuid, "" when zsazsa's galaxies do not have it."""
    for kind in campaign_overview.KIND_LABELS:
        _clusters(kind)
    tag = next((tag for tag, found in misp_store._cluster_uuids.items() if found == uuid), "")
    return (campaign_overview.element_from_tag(tag) or {}).get("value", "")


def galaxy_search(kind: str, query: str, limit: int = 60) -> list:
    """The clusters with ``query`` in their name, those that start with it
    first. Each has its key, so a page can tell which ones the campaign has."""
    wanted = query.strip().lower()
    hits = [(key, value) for key, (value, _tag) in _clusters(kind).items() if wanted in value.lower()]
    hits.sort(key=lambda h: (not h[1].lower().startswith(wanted), h[1].lower()))
    return [{"key": key, "value": value} for key, value in hits[:limit]]


def propose(campaign_uuid: str, log=lambda message: None) -> str:
    """Have the AI name context and dated moments that are in the text of the
    sources and not in the campaign. They wait for the analyst."""
    campaign = campaigns.get_campaign(campaign_uuid)
    if campaign is None:
        raise campaigns.CampaignError("This campaign profile is no longer in MISP.")
    texts = source_texts(campaign, log=log)
    if not texts:
        raise campaigns.CampaignError("None of the sources has text to read.")
    log("The model reads the sources")
    answer = llm.propose_campaign_context(campaign.title, _material(texts))
    if not answer:
        raise campaigns.CampaignError("The model's answer could not be used. Try again; the log says what it answered.")
    found = check_proposals(answer, campaign, texts)
    collection_cache.replace_campaign_proposals(campaign_uuid, found)
    return f"{len(found)} proposal{'s' if len(found) != 1 else ''} to look at" if found \
        else "The model found nothing that is not in the campaign already."


# ── Events that may belong here too ──────────────────────────────────────────

def suggestions(campaign, limit=10) -> list:
    """Events of Data collection that share a name, a CVE or an indicator with
    the campaign and are not in it. A shared indicator counts most, as a name
    such as a common tool says little."""
    held = {s.event_uuid for s in campaign.sources} | set(campaign.dismissed_events)
    groups = campaign_overview.context(campaign)
    names = [e["name"] for kind in ("malware", "actor") for e in groups[kind] if len(e["name"]) > 3]
    cves = {c for s in campaign.sources for c in s.cves}
    values = collection_cache.campaign_indicator_matches(campaign.uuid)
    left_out = {v.lower() for v in campaign.left_out_indicators}
    if not (names or cves or values):
        return []
    found = []
    for row in collection_cache.get_events(collection_cache.cached_source_ids(), [], None):
        if row["uuid"] in held or collection_cache.is_set_aside(row["tags"]):
            continue
        shared_values = [v for v in values.get(row["uuid"], []) if v.lower() not in left_out]
        shared_cves = sorted(cves & {c.upper() for c in row["vulnerability_ids"]})
        text = " ".join([row["info"] or "", *(t for t in row["tags"] if t.startswith("misp-galaxy:"))])
        shared_names = [n for n in names if matching.term_in_text(n, text)]
        score = 3 * len(shared_values) + 2 * len(shared_cves) + len(shared_names)
        if not score:
            continue
        count = len(shared_values)
        why = [f"{count} indicator{'s' if count != 1 else ''}"] if count else []
        found.append({"uuid": row["uuid"], "source_id": row["source_id"], "title": row["info"] or "",
                      "date": row["date"] or "", "tlp": collection_cache.event_tlp(row["tags"]),
                      "why": ", ".join(why + shared_cves + shared_names), "score": score})
    return sorted(found, key=lambda s: (s["score"], s["date"]), reverse=True)[:limit]
