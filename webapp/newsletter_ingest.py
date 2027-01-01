"""Shared newsletter ingest: publish selected article URLs to the scraper queue.

Used by the manual paste flow (data_collection routes), the automated IMAP
collector, and the pending-review approval, so all three build the same
misp-scraper messages and report the same delivery counts. Archiving the
newsletter itself stays in misp_store.create_newsletter_event.
"""

import logging
import urllib.parse

import requests

from core.net_safety import is_safe_public_url
from webapp import misp_store, newsletter_parsers, scraper_queue
from webapp.redis_client import RedisError

logger = logging.getLogger(__name__)

REDIRECT_TIMEOUT = 10


def _message(source: str, article: dict) -> dict:
    """Build one misp-scraper publish payload from a parsed article, with any
    tags of its own, as the web search gives it, and the day it was published
    when it has one, which the scraper dates its event by."""
    feed_tags = list(article.get("feed_tags") or [])
    section = (article.get("section") or "").strip()
    if section:
        feed_tags.append(f'zsazsa:newsletter-section="{misp_store.source_slug(section)}"')
    priority = (article.get("priority") or "").strip()
    if priority:
        feed_tags.append(f'zsazsa:newsletter-priority="{priority}"')
    message = {
        "link": (article.get("url") or "").strip(),
        "title": (article.get("title") or "").strip(),
        "feed_title": source,
        "feed": source,
        "feed_tags": feed_tags,
    }
    if article.get("published"):
        message["published"] = article["published"].strftime("%Y-%m-%d")
    return message


def public_urls(articles: list[dict]) -> list[str]:
    """The article links the scraper will be sent, as recorded on the archived
    newsletter: a link publish_articles refuses must not read as pushed."""
    return [a["url"] for a in articles if is_safe_public_url(a["url"])]


def publish_articles(source: str, articles: list[dict]) -> dict:
    """Publish each article's URL to the scraper channel.

    `articles` is a list of dicts with keys url, title, section, priority.
    Returns {"published", "failed", "no_subscriber", "refused"} counts. Articles
    without a URL are skipped. A newsletter can arrive from anyone who can mail
    the mailbox, and the scraper fetches whatever it is sent, so a link that is
    not a public web address is refused rather than handed to it.
    """
    published = failed = no_subscriber = refused = 0
    for article in articles:
        url = (article.get("url") or "").strip()
        if not url:
            continue
        if not is_safe_public_url(url):
            refused += 1
            logger.warning("%s: not sending a non-public link to the scraper", source)
            continue
        try:
            receivers = scraper_queue.publish(_message(source, article))
        except (OSError, RedisError) as exc:
            failed += 1
            logger.warning("scraper publish failed for %s: %s", article.get("url"), exc)
        else:
            published += 1
            if receivers == 0:
                no_subscriber += 1
    return {"published": published, "failed": failed, "no_subscriber": no_subscriber, "refused": refused}


def _redirect_target(session: requests.Session, url: str) -> str:
    """Where a Substack redirect leads, without the utm_ parameters Substack
    adds, or the redirect itself when it answers with something else. Raises
    when Substack cannot be reached."""
    reply = session.get(url, allow_redirects=False, timeout=REDIRECT_TIMEOUT)
    if not reply.is_redirect:
        logger.warning("Substack redirect %s answered %s", url, reply.status_code)
        return url
    parts = urllib.parse.urlsplit(urllib.parse.urljoin(url, reply.headers["Location"]))
    query = "&".join(p for p in parts.query.split("&") if p and not p.lower().startswith("utm_"))
    return urllib.parse.urlunsplit(parts._replace(query=query))


def follow_substack_redirects(articles: list[dict]) -> list[dict]:
    """The articles with each Substack redirect replaced by the address it leads
    to. The scraper then stores the article's own link, credits the site it is
    on, and can tell when a feed brought it in already. When Substack cannot be
    reached, the redirects are sent as they are, and the scraper follows them;
    one failure is enough, so a newsletter does not wait for each to time out."""
    followed, reachable = [], True
    with requests.Session() as session:
        for article in articles:
            url = newsletter_parsers.substack_redirect(article["url"])
            if url and reachable and is_safe_public_url(url):
                try:
                    url = _redirect_target(session, url)
                except requests.RequestException as exc:
                    logger.warning("could not follow Substack redirects, sending them as they are: %s", exc)
                    reachable = False
            followed.append({**article, "url": url} if url else article)
    return followed


def articles_from_parsed(parsed: dict) -> list[dict]:
    """Map parser output (newsletter_parsers.parse) to publish-ready article dicts."""
    out = []
    for a in parsed.get("articles", []):
        url = (a.get("primary_url") or "").strip()
        if not url:
            continue
        out.append({
            "url": url,
            "title": a.get("title", ""),
            "section": a.get("section", ""),
            "priority": a.get("priority_key", ""),
        })
    return out
