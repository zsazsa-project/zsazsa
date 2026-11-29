"""Whether an alert or a briefing story would tell a story already told.

The scraper reads an article again as a new event when its title changes, and
several sites write up one incident, so the same story reaches the analyser
more than once over days. Each candidate is compared with the alerts, or the
briefing stories, of the last ANALYSER_SIMILARITY_DAYS days, in any state, a
rejected one included. A cheap shortlist comes first: those that share
a CVE or a threat actor with it, a threat actor tagged on one and named in the
text of the other included, or enough of the words of their titles. Only
when there is one does a model call compare them, and say whether the
candidate adds facts the earlier one does not have. Without new facts it is a
duplicate; with them, an update of the earlier one.

One on the shortlist with the candidate's article, at the same address, is the
same story without new facts, and the model is not asked: two feeds can lead
the scraper to one article, and the model, given the same text twice, has
found new facts in it. Only a scraper event has an address here: an event from
another MISP server or a manual entry links references, which other stories
can link too (a vendor advisory, the NVD page of a CVE), and goes to the model.
An earlier alert's articles are read from its scraper source events, only once
it is on a shortlist, and once a run.
"""

import logging
import re
from datetime import datetime, timedelta, timezone
from urllib.parse import parse_qsl, urlencode, urlsplit

from analyser import event_state, llm, settings
from core.vuln_lookup import CVE_RE
from webapp import collection_cache, matching as req_matching, misp_store

logger = logging.getLogger(__name__)

_ACTOR_TAG = 'misp-galaxy:threat-actor="'


def story(product_id: str, title: str, content: str, actors=(), rejected: bool = False, urls=(),
          sources=None) -> dict:
    """A story as it is compared: an alert, a briefing story or a candidate.

    ``urls`` are the addresses of the articles it was made from. An alert has
    ``sources`` instead, its source event uuids and hints, which the article
    addresses are read from when they are needed.
    """
    return {"id": product_id, "title": title or "", "content": content or "",
            "cves": {cve.upper() for cve in CVE_RE.findall(f"{title}\n{content}")},
            "actors": {a.strip().lower() for a in actors if a and a.strip()}, "rejected": rejected,
            "urls": _addresses_of(urls), "sources": sources}


def address(url: str) -> str:
    """A URL as it is compared: the host in lower case and without "www.", no
    scheme, as one feed can link http and another https, no fragment, no utm_
    tracking parameters and no slash at the end of the path. Empty for one
    that is not a web address."""
    try:
        parts = urlsplit((url or "").strip())
    except ValueError:  # "http://[::1", from a feed that got it wrong
        return ""
    if parts.scheme.lower() not in ("http", "https") or not parts.netloc:
        return ""
    host = parts.netloc.lower().removeprefix("www.")
    query = urlencode([(k, v) for k, v in parse_qsl(parts.query, keep_blank_values=True)
                       if not k.lower().startswith("utm_")])
    return host + parts.path.rstrip("/") + (f"?{query}" if query else "")


def story_url(source_url: str, source_id: str) -> str:
    """The URL a briefing story is compared by: its source_url when its event
    came from the scraper, which an older story without a source_id did
    (event_state.source_of)."""
    return source_url if event_state.source_of(source_id or "") == "scraper" else ""


def event_story(event, summary: str, article: str, scraped: bool = False) -> dict:
    """An event as a candidate: its summary, or its article when it has none.
    Its CVEs are also those of its vulnerability attributes and of the
    article, which a summary can leave out. ``scraped`` says the scraper made
    it, and only then does it have an address."""
    actors = [t.name[len(_ACTOR_TAG):-1] for t in event.tags if t.name.startswith(_ACTOR_TAG)]
    candidate = story(event.uuid, event.info or "", summary or article, actors,
                      urls=[misp_store.article_link(event)] if scraped else ())
    candidate["cves"] |= {cve.upper() for cve in CVE_RE.findall(article)} | set(collection_cache.event_cves(event))
    return candidate


def _addresses_of(urls) -> set:
    return {a for a in map(address, urls) if a}


def _addresses(earlier: dict) -> set:
    """The article addresses of an earlier story, an alert's read from its
    source events the first time they are asked for."""
    if earlier.get("sources"):
        earlier["urls"] |= _addresses_of(misp_store.source_article_urls(*earlier["sources"]))
        earlier["sources"] = None
    return earlier["urls"]


def _since() -> datetime:
    days = settings.get("ANALYSER_SIMILARITY_DAYS")
    return datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(days=days)


def _scraped_sources(fia):
    """An alert's source events from the scraper, with their hints, or None.
    An older alert has no hint for an event, which then came from the scraper
    (event_state.source_of)."""
    hints = dict(fia.source_event_hints or {})
    uuids = [u for u in fia.source_event_uuids or [] if event_state.source_of(hints.get(u, "")) == "scraper"]
    return (uuids, hints) if uuids else None


def recent_alerts() -> list[dict]:
    """The alerts of the lookback, in any state."""
    return [story(fia.fia_id, fia.title, "\n".join([fia.summary, *fia.what_happened]), fia.threat_actors,
                  rejected=fia.review_state == misp_store.FIA_REVIEW_REJECTED, sources=_scraped_sources(fia))
            for fia in misp_store.list_fias(strict=True) if fia.created_at and fia.created_at >= _since()]


def recent_stories(but=None) -> list[dict]:
    """The stories of the briefings of the lookback, in any state, but those
    of ``but``, the draft the run adds to, which its overlap check covers."""
    oldest = _since().date().isoformat()
    stories = []
    for briefing in misp_store.list_briefings(strict=True):
        if briefing.date < oldest or (but is not None and briefing.uuid == but.uuid):
            continue
        rejected = briefing.review_state == misp_store.BRIEFING_REVIEW_REJECTED
        for s in briefing.stories:
            stories.append(story(f"the briefing of {briefing.date}", getattr(s, "title", ""),
                                 getattr(s, "content", ""), getattr(s, "threat_actors", None) or (),
                                 rejected=rejected,
                                 urls=[story_url(getattr(s, "source_url", ""), getattr(s, "source_id", ""))]))
    return stories


def _words(title: str) -> set:
    return {w for w in re.findall(r"[a-z0-9]+", title.lower()) if len(w) > 3}


def _names_an_actor_of(one: dict, other: dict) -> bool:
    """Whether one story's text names a threat actor the other has as one: an
    article names an actor more often than its event has its galaxy tag."""
    text = f"{one['title']}\n{one['content']}"
    return any(req_matching.term_in_text(actor, text) for actor in other["actors"])


def resembles(candidate: dict, earlier: dict) -> bool:
    """Whether two stories may be the same: a CVE or a threat actor in common,
    or enough of the words of their titles."""
    if (candidate["cves"] & earlier["cves"] or candidate["actors"] & earlier["actors"]
            or _names_an_actor_of(candidate, earlier) or _names_an_actor_of(earlier, candidate)):
        return True
    a, b = _words(candidate["title"]), _words(earlier["title"])
    return bool(a | b) and len(a & b) / len(a | b) >= settings.get("ANALYSER_SHORTLIST_OVERLAP")


def same_story(candidate: dict, earlier: list[dict]) -> dict | None:
    """The earlier story the candidate tells again, as {"story", "new_facts",
    "reason"}, or None when it is a new one. Raises when the model could not
    compare them: the caller drafts the candidate all the same, and says so."""
    shortlist = [s for s in earlier if resembles(candidate, s)]
    if not shortlist:
        return None
    if candidate["urls"]:
        for s in shortlist:
            same = candidate["urls"] & _addresses(s)
            if same:
                return {"story": s, "new_facts": False, "reason": f"the same article, at {min(same)}"}
    compared = llm.compare_stories(candidate, shortlist)
    threshold = settings.get("ANALYSER_SAME_STORY_SCORE")
    matches = [m for m in compared if m["score"] >= threshold]
    if not matches:
        return None
    best = max(matches, key=lambda m: m["score"])
    return {"story": shortlist[best["index"] - 1], "new_facts": best["new_facts"], "reason": best["reason"]}


def repeats(found: dict | None) -> bool:
    """Whether a story found to be the same is left out: it adds nothing, or
    the earlier one was rejected and that blocks an update."""
    return found is not None and (not found["new_facts"]
                                  or (found["story"]["rejected"] and settings.get("ANALYSER_REJECTED_BLOCKS_UPDATES")))
