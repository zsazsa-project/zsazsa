"""Web sources: sites zsazsa collects from in a format of their own, such as a
JSON feed or a weekly digest of links.

What a source is, and what it does with what it reads, is defined here in
SOURCES. Whether it is on, and its reliability, are settings in WEB_SOURCES,
saved from its row on the Collection sources page. A source is off until it is
switched on there.

run_web_sources.py reads the sources that are on. A source whose links go to
the scraper sends each item it has not sent before, under its own data
collection source and that of every web source, with its reliability. The
scraper adds only the source's own tag to an article it already has, so zsazsa
tags that event itself. An item published before the analyser's oldest event
(ANALYSER_MAX_EVENT_AGE_DAYS), or on a site in WEB_SOURCES_BLOCKED_DOMAINS, is
left out.
"""

import logging
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from urllib.parse import urlparse

import requests
from bs4 import BeautifulSoup

import config
from analyser import run_lock, settings as analyser_settings
from analyser.tagger import WEB_SOURCE_FEED
from core.db import log_pipeline_run_end, log_pipeline_run_start, row_connection
from webapp import misp_store, newsletter_ingest, web_search

logger = logging.getLogger(__name__)

DEFAULTS = {"WEB_SOURCES": {}, "WEB_SOURCES_BLOCKED_DOMAINS": []}
ACTION = "web-sources"
READ_TIMEOUT = 30
# An item's own tags, for a source with item_tags.
ITEM_TAG = 'zsazsa:web-source-tag="{}"'

# Each source by its id, with
#   title, description: what its row on the Collection sources page says;
#   url: the site, which the title links to;
#   json: the JSON Feed (https://jsonfeed.org) zsazsa reads, or
#   digest: the RSS feed of a Substack whose posts each gather the stories of
#     a week, as _read_digest reads it;
#   feed: the data collection source its events are under;
#   scraper: whether the links it reads go to the scraper, which fetches them;
#   reliability: its admiralty scale rating until another is chosen for it;
#   item_tags: whether its events get the tags of each item, as ITEM_TAG.
SOURCES = {
    "belgian-cyber-watch": {
        "title": "Belgian Cyber Watch",
        "description": "Cyber incidents in Belgium and CERT-EU advisories",
        "url": "https://belgianwatch.mygrc.eu/?lang=en",
        "json": "https://belgianwatch.mygrc.eu/feed.json?lang=en",
        "feed": "BelgianCyberWatch",
        "scraper": True,
        "reliability": "C",
        "item_tags": True,
    },
    "cto-at-ncsc": {
        "title": "CTO at NCSC",
        "description": "The weekly summary of the NCSC's CTO: threat intelligence, detection, vulnerabilities and exploitation",
        "url": "https://ctoatncsc.substack.com/",
        "digest": "https://ctoatncsc.substack.com/feed",
        "feed": "CTOatNCSC",
        "scraper": True,
        "reliability": "C",
        "item_tags": True,
    },
}


class Busy(RuntimeError):
    """Another run of the web sources has the lock."""


def settings() -> dict:
    """The web source settings of the configuration."""
    return {name: getattr(config, name, default) for name, default in DEFAULTS.items()}


def listed() -> list[dict]:
    """Every source, with whether it is on and its reliability as saved."""
    saved = settings()["WEB_SOURCES"]
    rows = []
    for sid, source in SOURCES.items():
        own = saved.get(sid, {})
        rows.append({**source, "id": sid, "enabled": bool(own.get("enabled")),
                     "reliability": own.get("reliability", source["reliability"]),
                     "default_reliability": source["reliability"],
                     "tag": misp_store._DATA_COLLECTION_SOURCE_TAG_PREFIX + source["feed"]})
    return rows


def to_read() -> list[dict]:
    """The sources a run reads: those switched on. Only sources whose links go
    to the scraper are read so far."""
    return [s for s in listed() if s["enabled"] and s["scraper"]]


def _published(value, parse=datetime.fromisoformat):
    """When an item was published, in UTC if it gives no time zone, or None."""
    try:
        published = parse(str(value))
    except ValueError:
        return None
    return published if published.tzinfo else published.replace(tzinfo=timezone.utc)


def _item_tags(tags) -> list[str]:
    if not isinstance(tags, list):
        return []
    values = (" ".join(str(tag).replace('"', "").split()).lower() for tag in tags)
    return list(dict.fromkeys(ITEM_TAG.format(value) for value in values if value))


def read_items(source: dict) -> list[dict]:
    """The items of a source with a link, each once, as {url, title, published,
    tags}; published is None for an item without a date, and tags are those of
    the item when the source has item_tags."""
    if "digest" in source:
        return _read_digest(source)
    reply = requests.get(source["json"], timeout=READ_TIMEOUT,
                         headers={"Accept": "application/feed+json, application/json"})
    reply.raise_for_status()
    feed = reply.json()
    items = feed.get("items") if isinstance(feed, dict) else None
    if not isinstance(items, list):
        raise ValueError("the feed has no items")
    found = {}
    for item in items:
        if not isinstance(item, dict) or not item.get("url"):
            continue
        url = str(item["url"]).strip()
        found.setdefault(url, {"url": url, "title": str(item.get("title") or "").strip(),
                               "published": _published(item.get("date_published")),
                               "tags": _item_tags(item.get("tags")) if source["item_tags"] else []})
    return list(found.values())


def _only_link(paragraph):
    """The link of a paragraph that is that link and nothing else."""
    links = paragraph.find_all("a", href=True)
    if len(links) != 1:
        return None
    text = links[0].get_text(strip=True)
    return links[0] if text and paragraph.get_text(strip=True) == text else None


def _stories(html: str):
    """(link, title, section) for each story of a digest post. A section is
    headed <h1>. In it, a story has a heading, the publisher and a quote, and
    then a paragraph that is only its link; a heading without one, such as
    "Reporting on Russia", heads the stories below it. A list of links is a
    story per item, titled by its link. The highlights before the first
    section are left out, and so is the Footnotes section at the end, with its
    reports and podcasts."""
    section, heading = None, ""
    for element in BeautifulSoup(html, "html.parser").find_all(recursive=False):
        if element.name == "h1":
            section, heading = element.get_text(" ", strip=True), ""
        elif section is None or section.lower() == "footnotes":
            continue
        elif element.name in ("h2", "h3"):
            heading = element.get_text(" ", strip=True)
        elif element.name == "p" and heading and (link := _only_link(element)):
            yield link["href"], heading, section
            heading = ""
        elif element.name == "ul":
            for item in element.find_all("li", recursive=False):
                paragraph = item.find("p", recursive=False)
                if paragraph and (link := _only_link(paragraph)):
                    yield link["href"], link.get_text(" ", strip=True), section


def _read_digest(source: dict) -> list[dict]:
    """The stories of each post in a source's digest feed, as read_items gives
    them, each dated by its post and tagged with its section."""
    reply = requests.get(source["digest"], timeout=READ_TIMEOUT,
                         headers={"Accept": "application/rss+xml, application/xml"})
    reply.raise_for_status()
    try:
        rss = ET.fromstring(reply.content)
    except ET.ParseError as exc:
        raise ValueError(f"the feed is not RSS: {exc}") from exc
    if rss.tag != "rss":
        raise ValueError("the feed is not RSS")
    found = {}
    for post in rss.findall("./channel/item"):
        published = _published(post.findtext("pubDate"), parsedate_to_datetime)
        html = post.findtext("{http://purl.org/rss/1.0/modules/content/}encoded", "")
        for url, title, section in _stories(html):
            url = url.strip()
            if url:
                found.setdefault(url, {"url": url, "title": title, "published": published,
                                       "tags": _item_tags([section]) if source["item_tags"] else []})
    return list(found.values())


def _sent_before(source_id: str, urls: list[str]) -> set:
    if not urls:
        return set()
    with row_connection() as conn:
        rows = conn.execute(f"SELECT url FROM web_source_urls WHERE source = ? AND url IN ({','.join('?' * len(urls))})",
                            [source_id, *urls]).fetchall()
    return {row["url"] for row in rows}


def _record(source_id: str, url: str, run_id: int, outcome: str) -> None:
    with row_connection() as conn:
        conn.execute("INSERT INTO web_source_urls (source, url, run_id, outcome) VALUES (?, ?, ?, ?)",
                     (source_id, url, run_id, outcome))


def _tag_event(misp, event_uuid: str, tags: list[str]) -> str:
    try:
        for tag in tags:
            misp_store._tag_local(misp, event_uuid, tag)
    except (RuntimeError, requests.RequestException) as exc:
        logger.warning("web sources: could not tag scraper event %s: %s", event_uuid, exc)
        return "failed"
    return "tagged"


def _send(run_id: int, source: dict, items: list[dict]) -> dict:
    """Send the scraper the items this source has not sent before, and tag the
    event of those its MISP already has. A link the scraper was not sent, as
    when nothing listened on its channel, or whose event could not be tagged,
    is tried again by the next run, and so are the rest once its Redis did not
    answer. Raises when the scraper's MISP cannot say which it has, as web
    search does."""
    counts = {"known": 0, "sent": 0, "tagged": 0, "refused": 0, "failed": 0}
    known = _sent_before(source["id"], [item["url"] for item in items])
    new = [item for item in items if item["url"] not in known]
    counts["known"] = len(items) - len(new)
    on_scraper = web_search._on_scraper(new)
    misp = misp_store._scraper_misp() if on_scraper else None
    prefix = misp_store._DATA_COLLECTION_SOURCE_TAG_PREFIX
    reliability = misp_store._ADMIRALTY_SOURCE_TAGS.get(source["reliability"])
    redis_down = False
    for item in new:
        tags = [prefix + WEB_SOURCE_FEED, *item["tags"]]
        event_uuid = on_scraper.get(web_search.normalise_url(item["url"]))
        if event_uuid:
            # The event keeps the reliability it has.
            outcome = _tag_event(misp, event_uuid, [*tags, prefix + source["feed"]])
        elif redis_down:
            outcome = "failed"
        else:
            sent = newsletter_ingest.publish_articles(
                source["feed"], [{**item, "feed_tags": [*tags, reliability] if reliability else tags}])
            if sent["refused"]:
                outcome = "refused"
            elif sent["published"] and not sent["no_subscriber"]:
                outcome = "sent"
            else:
                outcome = "failed"
                redis_down = bool(sent["failed"])
        if outcome != "failed":
            _record(source["id"], item["url"], run_id, outcome)
        counts[outcome] += 1
    return counts


def run(started_by: str, triggered_by: str) -> dict:
    """Read every source that is on and send what is new. Returns the result
    the run history keeps."""
    token, holder = run_lock.acquire(ACTION, "Web sources", started_by, name=ACTION)
    if not token:
        raise Busy(f"The web sources are already being read: {run_lock.describe(holder)}")
    run_id = log_pipeline_run_start(ACTION, triggered_by=triggered_by)
    try:
        result = _run(run_id)
    except Exception as exc:
        log_pipeline_run_end(run_id, "failed", {"message": f"Failed: {exc}"})
        raise
    finally:
        run_lock.release(token, name=ACTION)
    log_pipeline_run_end(run_id, "completed", result)
    return result


def _left_out(url: str, domains: list[str]) -> bool:
    try:
        host = urlparse(url).hostname or ""
    except ValueError:  # "http://[::1", which publish_articles refuses
        return False
    return any(host == d or host.endswith("." + d) for d in domains)


def _run(run_id: int) -> dict:
    since = datetime.now(timezone.utc) - timedelta(days=analyser_settings.get("ANALYSER_MAX_EVENT_AGE_DAYS"))
    blocked = [d.lower() for d in settings()["WEB_SOURCES_BLOCKED_DOMAINS"]]
    per_source, parts = {}, []
    for source in to_read():
        try:
            items = read_items(source)
        except (requests.RequestException, ValueError) as exc:
            logger.warning("web source %s could not be read: %s", source["id"], exc)
            per_source[source["id"]] = {"error": str(exc)}
            parts.append(f"{source['title']}: could not be read")
            continue
        recent = [item for item in items if item["published"] is None or item["published"] >= since]
        kept = [item for item in recent if not _left_out(item["url"], blocked)]
        counts = {"items": len(recent), "older": len(items) - len(recent), "left_out": len(recent) - len(kept),
                  **_send(run_id, source, kept)}
        per_source[source["id"]] = counts
        part = f"{source['title']}: {counts['items']} recent items"
        if counts["left_out"]:
            part += f", {counts['left_out']} on a site left out"
        part += f", {counts['known']} seen before, {counts['sent']} sent to the scraper"
        if counts["tagged"]:
            part += f", {counts['tagged']} the scraper already had and tagged"
        if counts["refused"]:
            part += f", {counts['refused']} refused"
        if counts["failed"]:
            part += f", {counts['failed']} to try again"
        parts.append(part)
    message = "; ".join(parts) + "." if parts else "No web source is switched on."
    logger.info("web sources: %s", message)
    return {"message": message, "sources": per_source}
