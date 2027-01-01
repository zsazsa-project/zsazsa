"""The web search for missed stories.

Claude searches the web for articles the misp-scraper's feeds did not bring in,
and the new ones go to the scraper, which fetches each one like any other
article. The analyser then judges them as it judges every scraper event.

A run makes its queries from the focus points and the scope of the active PIRs
and GIRs, one per category, and, each when switched on, from the questions of
the active PIRs, the topics of the active GIRs and the questions of the open
RFIs. Each query is one request to Claude with its web search tool, answered
as JSON. An article is kept only when its URL is among the search results, so
the model cannot make one up, and it is sent only when neither the scraper's
MISP nor an earlier run has it.

run_web_search.py starts a run from cron, Run now on the Collection sources
page from the web app.
"""

import json
import logging
import re
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from urllib.parse import urlparse, urlunparse

import anthropic

import config
from analyser import llm, relevance, run_lock
from analyser.tagger import WEB_SEARCH_FEED, WEB_SOURCE_FEED
from core.db import get_latest_pipeline_run, log_llm_usage, log_pipeline_run_end, log_pipeline_run_start, row_connection
from webapp import job_store, matching, misp_store, newsletter_ingest
from webapp.models import FOCUS_POINT_SETTINGS
from webapp.utils import scraper_enabled

logger = logging.getLogger(__name__)

DEFAULTS = {
    "WEB_SEARCH_ENABLED": False,
    "WEB_SEARCH_MODEL": "claude-haiku-5-5",
    "WEB_SEARCH_API_KEY": "",
    "WEB_SEARCH_PIRS": False,
    "WEB_SEARCH_GIRS": False,
    "WEB_SEARCH_RFIS": False,
    "WEB_SEARCH_RUNS_PER_DAY": 2,
    "WEB_SEARCH_HOURS": 48,
    "WEB_SEARCH_MAX_SEARCHES_PER_RUN": 30,
    "WEB_SEARCH_MAX_SEARCHES_PER_QUERY": 3,
    "WEB_SEARCH_BLOCKED_DOMAINS": [],
    # The source reliability of an article from a site without a feed of its own.
    "WEB_SEARCH_RELIABILITY": "C",
}

# The models the card offers, cheapest first, with their price in dollars per
# million input and output tokens, as on Anthropic's pricing page in December
# 2026. Haiku's is for requests of up to 100,000 input tokens, which a query
# stays well under.
MODELS = {
    "claude-haiku-5-5": (0.10, 0.50),
    "claude-sonnet-5-6": (2.00, 10.00),
    "claude-opus-5-6": (4.00, 20.00),
}
# Ten dollars per thousand searches, whatever the model.
SEARCH_PRICE = 0.01

# The run log action, the job and the lock of a run.
ACTION = "web-search"
ORIGIN_TAG = 'zsazsa:web-search="{}"'
_RELIABILITY_PREFIX = "admiralty-scale:source-reliability="
# The events of a feed whose site and reliability are read to tell its own.
_FEED_EVENTS_READ = 10
# Most names of one category in one query: a longer list is split.
_NAMES_PER_QUERY = 8
# The outcomes a later run treats as handled. A URL that failed to send is
# sent when a search finds it again.
_HANDLED = ("known", "sent", "refused")

# The same as the scraper's, so a URL is compared the way it stores it.
_TRACKING_PARAMETERS = ("fbclid", "gclid", "msclkid", "mc_cid", "mc_eid", "_hsenc", "_hsmi")
_IPV4 = re.compile(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$")
# The scraper's default own_site_subdomains, which site() has to agree with.
_OWN_SITE_SUBDOMAINS = ("substack.com", "blogspot.com", "github.io", "wordpress.com")

_ANSWER_SCHEMA = {
    "type": "object",
    "properties": {
        "articles": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "url": {"type": "string"},
                    "published": {"type": ["string", "null"], "description": "YYYY-MM-DD, or null when unknown"},
                },
                "required": ["url", "published"],
                "additionalProperties": False,
            },
        },
    },
    "required": ["articles"],
    "additionalProperties": False,
}

# The scope field of a PIR or GIR that goes with each focus point list.
_SCOPE_OF_SETTING = {
    "FOCUS_POINTS_GEOGRAPHIES": "geographic_scope",
    "FOCUS_POINTS_SECTORS": "sectors",
    "FOCUS_POINTS_THREAT_ACTORS": "threat_actors",
    "FOCUS_POINTS_THREAT_TYPES": "threat_types",
    "FOCUS_POINTS_TECHNOLOGIES": "technology",
    "FOCUS_POINTS_VENDORS": "vendor",
}


def settings() -> dict:
    """The WEB_SEARCH_* settings of the configuration."""
    return {name: getattr(config, name, default) for name, default in DEFAULTS.items()}


def estimate_per_day(values: dict) -> float:
    """What a day of runs at these limits costs at most, in dollars, assuming
    15,000 input tokens per search and 2,000 output tokens per query."""
    price_in, price_out = MODELS.get(values["WEB_SEARCH_MODEL"], (0.0, 0.0))
    searches = values["WEB_SEARCH_RUNS_PER_DAY"] * values["WEB_SEARCH_MAX_SEARCHES_PER_RUN"]
    queries = searches / max(1, values["WEB_SEARCH_MAX_SEARCHES_PER_QUERY"])
    return searches * (SEARCH_PRICE + 15_000 * price_in / 1e6) + queries * 2_000 * price_out / 1e6


def _cost(model: str, input_tokens: int, output_tokens: int, searches: int) -> float:
    price_in, price_out = MODELS.get(model, (0.0, 0.0))
    return (input_tokens * price_in + output_tokens * price_out) / 1e6 + searches * SEARCH_PRICE


# ── Queries ──────────────────────────────────────────────────────────────────

def queries(values: dict) -> list[dict]:
    """What a run would search for, as [{"origin", "text"}]. The origin is
    "focus" or the id of the PIR, GIR or RFI the query came from. Only
    questions and topics go out, never who owns or asked them."""
    pirs, girs = matching.get_requirements(strict=True)
    # A PIR nobody wants answered is left out, as the analyser leaves it out.
    pirs = [p for p in pirs if p.priority != "Won't have"]
    result = []
    for label, setting in FOCUS_POINT_SETTINGS.items():
        names = _names(setting, [*pirs, *girs])
        for i in range(0, len(names), _NAMES_PER_QUERY):
            result.append({"origin": "focus", "text": f"{label}: {', '.join(names[i:i + _NAMES_PER_QUERY])}"})
    if values["WEB_SEARCH_PIRS"]:
        result += [{"origin": p.pir_id, "text": p.question} for p in pirs if p.question]
    if values["WEB_SEARCH_GIRS"]:
        result += [{"origin": g.gir_id, "text": g.topic} for g in girs if g.topic]
    if values["WEB_SEARCH_RFIS"]:
        result += [{"origin": r.rfi_id, "text": r.question} for r in misp_store.list_rfis(strict=True)
                   if r.status in misp_store.RFI_OPEN_STATUSES and r.question]
    return result


def _names(setting: str, requirements: list) -> list[str]:
    """The focus points of one list and the scope items of the requirements
    in that category, each once whatever its case."""
    scope = [str(item).strip() for req in requirements for item in getattr(req, _SCOPE_OF_SETTING[setting])]
    names = {}
    for name in [*relevance.focus_names(setting), *scope]:
        if name:
            names.setdefault(name.lower(), name)
    return list(names.values())


# ── Searching ────────────────────────────────────────────────────────────────

def client(api_key: str):
    # A query searches several times and reads what it found, which can take
    # minutes; the SDK retries what is worth retrying.
    return anthropic.Anthropic(api_key=api_key, timeout=600)


def search(api, query: dict, values: dict, max_uses: int, since: datetime) -> dict:
    """One query: {"articles": [{"url", "title"}], "searches", "input_tokens",
    "output_tokens", "dropped"}. "dropped" says why the answer was not used,
    and is empty when it was."""
    tool = {"type": "web_search_20260318", "name": "web_search", "max_uses": max_uses}
    if values["WEB_SEARCH_BLOCKED_DOMAINS"]:
        tool["blocked_domains"] = values["WEB_SEARCH_BLOCKED_DOMAINS"]
    messages = [{"role": "user", "content": f"{query['text']}\n\nPublished since {since:%Y-%m-%d %H:%M} UTC."}]
    found = {"articles": [], "searches": 0, "input_tokens": 0, "output_tokens": 0, "dropped": ""}
    results = {}
    # A search loop that reached the server's limit pauses, and is continued
    # once by sending its answer back, with the searches it has left.
    for _ in range(2):
        response = api.messages.create(
            model=values["WEB_SEARCH_MODEL"], max_tokens=8000, system=llm.read_prompt("web_search.md"),
            messages=messages, tools=[tool],
            output_config={"effort": "low", "format": {"type": "json_schema", "schema": _ANSWER_SCHEMA}},
        )
        usage = response.usage
        searches = usage.server_tool_use.web_search_requests if usage.server_tool_use else 0
        found["searches"] += searches
        found["input_tokens"] += usage.input_tokens
        found["output_tokens"] += usage.output_tokens
        log_llm_usage("web_search", values["WEB_SEARCH_MODEL"], usage.input_tokens, usage.output_tokens,
                      usage.input_tokens + usage.output_tokens, provider="anthropic")
        results.update(_search_results(response.content))
        left = max_uses - found["searches"]
        if response.stop_reason != "pause_turn" or left <= 0:
            break
        tool = {**tool, "max_uses": left}
        messages.append({"role": "assistant", "content": response.content})
    if response.stop_reason != "end_turn":
        found["dropped"] = response.stop_reason
        return found
    answer = _answer(response.content)
    if answer is None:
        found["dropped"] = "unreadable"
        return found
    cutoff = since.date()
    unknown = old = 0
    for article in answer:
        result = results.get(normalise_url(str(article.get("url") or "")))
        if not result:
            unknown += 1
            continue
        published = _date(article.get("published"))
        if published and published < cutoff:
            old += 1
            continue
        found["articles"].append({"url": result.url, "title": result.title})
    logger.info("web search query %s: %d search results, %d articles in the answer, %d not among the results,"
                " %d published before %s", query["origin"], len(results), len(answer), unknown, old, cutoff)
    return found


def _search_results(content) -> dict:
    """The search results in a response, by their normalised URL: the URL the
    model gives back can differ in a slash or a tracking parameter."""
    results = {}
    for block in content:
        if block.type == "web_search_tool_result" and isinstance(block.content, list):
            results.update({normalise_url(r.url): r for r in block.content})
    return results


def _answer(content) -> list | None:
    """The articles of the JSON answer, which is the last text block: an
    earlier one can be text around a search."""
    texts = [block.text for block in content if block.type == "text"]
    if not texts:
        return None
    try:
        articles = json.loads(texts[-1]).get("articles")
    except (ValueError, AttributeError):
        return None
    return [a for a in articles if isinstance(a, dict)] if isinstance(articles, list) else None


def _date(value):
    try:
        return datetime.strptime(str(value), "%Y-%m-%d").date()
    except ValueError:
        return None


# ── What zsazsa has ──────────────────────────────────────────────────────────

def normalise_url(url: str) -> str:
    """An article's URL as the scraper's normalise_url() stores it, which
    analyser.similarity.address() does not: that one drops the scheme."""
    try:
        parsed = urlparse(url)
    except ValueError:  # "http://[::1", which no search result is
        return url
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        return url
    query = [p for p in parsed.query.split("&")
             if p and not (name := p.split("=")[0].lower()).startswith("utm_") and name not in _TRACKING_PARAMETERS]
    return urlunparse(("https", parsed.netloc.lower(), parsed.path.rstrip("/") or "/", parsed.params, "&".join(query), ""))


def site(url: str) -> str:
    """The site of a URL as the scraper tags it: the last two labels of its
    host name, or direct-ip. On a blog platform each publication is a site of
    its own, netaskari.substack.com rather than substack.com."""
    host = urlparse(url).hostname or ""
    if _IPV4.match(host):
        return "direct-ip"
    name = host.rstrip(".").removeprefix("www.")
    for platform in _OWN_SITE_SUBDOMAINS:
        if name == platform:
            return platform
        if name.endswith("." + platform):
            return name.removesuffix("." + platform).split(".")[-1] + "." + platform
    return ".".join(host.split(".")[-2:])


def _handled_urls(urls: list[str]) -> set:
    """The URLs among these that an earlier run found and dealt with."""
    if not urls:
        return set()
    with row_connection() as conn:
        rows = conn.execute(
            f"SELECT url FROM web_search_urls WHERE outcome IN ({','.join('?' * len(_HANDLED))})"
            f" AND url IN ({','.join('?' * len(urls))})", [*_HANDLED, *urls]).fetchall()
    return {row["url"] for row in rows}


def _on_scraper(articles: list[dict]) -> dict:
    """{normalised URL: event uuid} for those of these the scraper's MISP has
    an article for: the search the scraper makes before it creates an event,
    for all of them at once. The scraper answers a link it has by adding the
    feed it came from to that event, which would credit the web search with an
    article a feed brought in. So this raises when MISP cannot say, rather than
    send them all."""
    values = sorted({v for a in articles for v in (a["url"], normalise_url(a["url"]))})
    if not values:
        return {}
    result = misp_store._scraper_misp().search(
        controller="attributes", type_attribute="link", category="External analysis", value=values,
        tags=[config.SCRAPER_MARKER_TAG], pythonify=True)
    if isinstance(result, dict):
        raise RuntimeError(f"the scraper MISP could not be searched: {result.get('errors') or result}")
    return {normalise_url(a.value): a.Event.uuid for a in result if a.comment == "Blog URL"}


def site_feeds() -> dict:
    """{site: [tag, ...]}: the tag of the scraper feed that is a site's own,
    spelled as on its events, and its source reliability when its events agree
    on one. A feed is a site's own when its newest events are all from that
    site, which leaves out a newsletter or an aggregator. The feeds of the web
    search and the web sources bring in any site, so they are left out too.
    Of two feeds of one site, the one with more events. A feed that cannot be
    read is left out."""
    # Imported here rather than at module scope: web_sources imports this module.
    from webapp import web_sources
    any_site = {WEB_SEARCH_FEED, WEB_SOURCE_FEED, *(s["feed"] for s in web_sources.SOURCES.values())}
    feeds, _sites = misp_store.scraper_tag_counts()
    misp = misp_store._scraper_misp()
    result = {}
    for feed in feeds:
        if feed["source_feed"] in any_site:
            continue
        events = misp.search(controller="events", metadata=True, tags=[feed["tag"]], limit=_FEED_EVENTS_READ,
                             order=misp_store.NEWEST_FIRST, excludeLocalTags=False, pythonify=True)
        if isinstance(events, dict) or not events:
            continue
        tags = [{t.name for t in event.tags} for event in events]
        sites = {name for event_tags in tags for name in event_tags if name.startswith(misp_store._PRIMARY_SOURCE_TAG_PREFIX)}
        if len(sites) != 1 or not all(sites & event_tags for event_tags in tags):
            continue
        reliability = {name for event_tags in tags for name in event_tags if name.startswith(_RELIABILITY_PREFIX)}
        own = [feed["tag"]]
        if len(reliability) == 1 and all(reliability & event_tags for event_tags in tags):
            own += reliability
        result.setdefault(sites.pop()[len(misp_store._PRIMARY_SOURCE_TAG_PREFIX):], own)
    return result


def unfetched_sites(blocked: list[str]) -> list[dict]:
    """The hosts of the articles the web search sent in the last thirty days
    that the scraper could not fetch, [{"site", "n", "status"}], most first.
    The host, as the scraper's site tag is too wide to leave out: for
    ncsc.gov.uk it is gov.uk. A host the search already leaves out is not
    listed, nor an IP address. Raises when the scraper MISP cannot be searched
    in full."""
    misp = misp_store._scraper_misp()
    since = (datetime.now(timezone.utc).date() - timedelta(days=misp_store.SCRAPER_SEEN_SOURCES_DAYS)).isoformat()
    events = misp_store._search_all(
        misp, strict=True, tags=[misp_store._DATA_COLLECTION_SOURCE_TAG_PREFIX + WEB_SEARCH_FEED],
        date_from=since, metadata=True, pythonify=True, excludeLocalTags=False)
    prefix = misp_store._SCRAPER_HTTP_ERROR_TAG_PREFIX
    errors = {}
    for event in events:
        codes = {t.name[len(prefix):] for t in event.tags if t.name.startswith(prefix)}
        if codes:
            errors[event.id] = codes
    if not errors:
        return []
    # Only the links of these: an event the scraper fetched has the whole article.
    links = misp.search(controller="attributes", eventid=list(errors), type_attribute="link",
                        category="External analysis", pythonify=True)
    if isinstance(links, dict):
        raise RuntimeError(f"the scraper MISP could not be searched: {links.get('errors') or links}")
    counts, statuses = Counter(), defaultdict(set)
    for link in links:
        host = (urlparse(link.value).hostname or "").removeprefix("www.")
        if link.comment == "Blog URL" and host and not _IPV4.match(host):
            counts[host] += 1
            statuses[host] |= errors[link.event_id]
    left_out = [d.lower() for d in blocked]
    return [{"site": host, "n": n, "status": ", ".join(sorted(statuses[host]))}
            for host, n in sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))
            if not any(host == d or host.endswith("." + d) for d in left_out)]


def _record(run_id: int, url: str, origin: str, outcome: str) -> None:
    with row_connection() as conn:
        conn.execute(
            "INSERT INTO web_search_urls (url, run_id, origin, outcome) VALUES (?, ?, ?, ?)"
            " ON CONFLICT(url) DO UPDATE SET run_id = excluded.run_id, origin = excluded.origin,"
            " outcome = excluded.outcome",
            (url, run_id, origin, outcome))


# ── A run ────────────────────────────────────────────────────────────────────

class Busy(RuntimeError):
    """Another web search run has the lock."""


def cannot_run(values: dict) -> str:
    """Why a run cannot start, or "" when it can."""
    if not values["WEB_SEARCH_API_KEY"]:
        return "No Anthropic API key is set."
    if not scraper_enabled():
        return "The web search sends what it finds to the scraper, and none is configured."
    return ""


def due(values: dict) -> bool:
    """Whether a scheduled run is due: the last run, however it was started,
    is older than a day divided by the runs a day. cron starts the check every
    hour, so a few minutes early count as on time."""
    last = get_latest_pipeline_run(ACTION)
    if not last:
        return True
    started = datetime.fromisoformat(last["started_at"]).replace(tzinfo=timezone.utc)
    every = timedelta(hours=24 / max(1, values["WEB_SEARCH_RUNS_PER_DAY"])) - timedelta(minutes=5)
    return datetime.now(timezone.utc) - started >= every


def run(started_by: str, triggered_by: str, job_id: str = "") -> dict:
    """One run, from the queries to sending what is new. Returns its result,
    as the run history keeps it."""
    values = settings()
    reason = cannot_run(values)
    if reason:
        raise RuntimeError(reason)
    token, holder = run_lock.acquire(ACTION, "Web search", started_by, job_id=job_id, name=ACTION)
    if not token:
        raise Busy(f"A web search is already running: {run_lock.describe(holder)}")
    run_id = log_pipeline_run_start(ACTION, triggered_by=triggered_by)
    try:
        result = _run(run_id, values, token, job_id)
    except Exception as exc:
        log_pipeline_run_end(run_id, "failed", {"message": f"Failed: {exc}"})
        raise
    finally:
        run_lock.release(token, name=ACTION)
    log_pipeline_run_end(run_id, "completed", result)
    return result


def _progress(job_id: str, message: str) -> None:
    if job_id:
        job_store.update_job(job_id, message=message)
    logger.info("web search: %s", message)


def _send(run_id: int, found: dict, values: dict, counts: dict) -> None:
    """Send the scraper what neither an earlier run nor its MISP has, and
    count what became of each article found."""
    handled = _handled_urls(list(found))
    new = {url: a for url, a in found.items() if url not in handled}
    counts["known"] = len(found) - len(new)
    on_scraper = _on_scraper(list(new.values()))
    for url in on_scraper.keys() & new.keys():
        _record(run_id, url, new.pop(url)["origin"], "known")
        counts["known"] += 1
    try:
        feeds = site_feeds() if new else {}
    except Exception as exc:
        # The searches are paid for: the articles go without the feed of
        # their site rather than not at all, and without a reliability, as
        # their site may well have a feed.
        logger.warning("web search: could not read the feeds of the scraper: %s", exc)
        feeds = None
    reliability = misp_store._ADMIRALTY_SOURCE_TAGS.get(values["WEB_SEARCH_RELIABILITY"])
    for url, article in new.items():
        if feeds is None:
            own = []
        else:
            own = feeds.get(site(url)) or ([reliability] if reliability else [])
        tags = [ORIGIN_TAG.format(article["origin"]), *own]
        sent = newsletter_ingest.publish_articles(WEB_SEARCH_FEED, [{**article, "feed_tags": tags}])
        if sent["refused"]:
            outcome = "refused"
        elif sent["published"] and not sent["no_subscriber"]:
            outcome = "sent"
        else:
            outcome = "failed"
        _record(run_id, url, article["origin"], outcome)
        counts[outcome] += 1


def _run(run_id: int, values: dict, token: str, job_id: str) -> dict:
    api = client(values["WEB_SEARCH_API_KEY"])
    since = datetime.now(timezone.utc) - timedelta(hours=values["WEB_SEARCH_HOURS"])
    planned = queries(values)
    # A run that reaches its searches limit leaves the queries after it to the
    # next run, which starts where the last completed one stopped.
    last = get_latest_pipeline_run(ACTION, status="completed")
    start = ((last or {}).get("result") or {}).get("next_query", 0) % len(planned) if planned else 0
    planned = planned[start:] + planned[:start]
    counts = {"queries": 0, "searches": 0, "results": 0, "known": 0, "refused": 0, "sent": 0, "failed": 0,
              "dropped": 0}
    input_tokens = output_tokens = 0
    found = {}
    stopped = ""
    for number, query in enumerate(planned, 1):
        left = values["WEB_SEARCH_MAX_SEARCHES_PER_RUN"] - counts["searches"]
        if left <= 0:
            break
        if not run_lock.refresh(token, name=ACTION):
            raise run_lock.Lost("The web search lock was taken over by another run")
        _progress(job_id, f"Searching {number} of {len(planned)}: {query['origin']}")
        counts["queries"] += 1
        try:
            answer = search(api, query, values, min(values["WEB_SEARCH_MAX_SEARCHES_PER_QUERY"], left), since)
        except anthropic.APIError as exc:
            # An overloaded or busy Anthropic is worth the next query.
            if isinstance(exc, anthropic.APIStatusError) and (exc.status_code >= 500 or exc.status_code == 429):
                logger.warning("web search query %s failed: %s", query["origin"], exc)
                counts["dropped"] += 1
                continue
            # A refused key, model or request, or no connection, holds for
            # every query. What the queries before found is paid for, and sent.
            if not counts["searches"]:
                raise
            logger.warning("web search stopped at query %s: %s", query["origin"], exc)
            stopped = f"Stopped at query {number} of {len(planned)}: {exc}"
            break
        counts["searches"] += answer["searches"]
        input_tokens += answer["input_tokens"]
        output_tokens += answer["output_tokens"]
        if answer["dropped"]:
            logger.warning("web search query %s dropped: %s", query["origin"], answer["dropped"])
            counts["dropped"] += 1
        for article in answer["articles"]:
            found.setdefault(normalise_url(article["url"]), {**article, "origin": query["origin"]})
    counts["results"] = len(found)
    _send(run_id, found, values, counts)

    # The query a refusal stopped at was not searched, and goes first next time.
    next_query = (start + counts["queries"] - bool(stopped)) % len(planned) if planned else 0
    cost = _cost(values["WEB_SEARCH_MODEL"], input_tokens, output_tokens, counts["searches"])
    message = (f"Queries: {counts['queries']}, searches: {counts['searches']},"
               f" articles found: {counts['results']}, already known: {counts['known']},"
               f" refused: {counts['refused']}, sent to the scraper: {counts['sent']}")
    if counts["failed"]:
        message += f", not sent: {counts['failed']}"
    if counts["dropped"]:
        message += f", queries without an answer: {counts['dropped']}"
    message += f". Cost ${cost:.2f}."
    if stopped:
        message += f" {stopped}"
    _progress(job_id, message)
    return {"message": message, **counts, "next_query": next_query, "cost": round(cost, 4),
            "model": values["WEB_SEARCH_MODEL"]}
