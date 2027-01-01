"""Web sources (webapp/web_sources.py) and their card on the Collection sources
page, with the MISP scraper card that now holds the settings of the queue the
manual sources push into.

A source is off, at the reliability it was defined with, until its row is
saved, and each source has what its row needs. The card has a row per source:
its switch, a tick when its links go to the scraper, its reliability with the
default marked, and its title, which opens the site, its description and its
data collection tag, which opens its events on Data collection. Saving keeps
only the sources there are and a rating the admiralty scale has, and a save of
the Settings page keeps what the card saved, as does the list of domains to
leave out, kept as bare domains. The scraper's queue settings are a subcard of
the scraper card, each with a form and a save of its own.

A source's JSON Feed gives its items with a link, each once. A digest feed
gives a story for each heading followed by a paragraph that is only its link,
and for each link in a list of links, under the section it is in, and leaves
out what comes before the first section and the footnotes.

A run reads each source switched on whose links go to the scraper, and sends each recent item it has not sent before, under the source's
data collection source, with the tag of all web sources and the source's
reliability, and for a source with item tags the tags of the item. An article
the scraper's MISP already has is not sent: its event gets those tags from
zsazsa, but not the reliability. A link nothing took, or whose event could not
be tagged, is tried again by the next run, one older than the analyser reads or
on a site left out is not sent, one that is no address is refused without
failing the run, a scraper MISP that cannot say what it has fails the run, and
a run is in the run log and holds its lock. run_web_sources.py runs only with a
source switched on and a scraper, and fails only when the run does, not when
another run has the lock. The feed, the scraper's MISP and Redis are stubbed,
and the database and the settings are the test's own.

    python -m unittest tests.test_web_sources
"""

import shutil
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import parse_qs, urlsplit
from unittest import mock

import requests
from bs4 import BeautifulSoup
from flask import Flask
from pymisp import MISPAttribute, MISPEvent, PyMISP

import config
import run_web_sources
from analyser import run_lock
from core import db, net_safety
from webapp import collection_cache, create_app, misp_store, newsletter_ingest, web_sources
from webapp.routes import collection_sources, config_page

SOURCES = {
    "belgian-watch": {"title": "Belgian watch", "description": "Incidents in Belgium.",
                      "url": "https://watch.example.be/", "json": "https://watch.example.be/feed.json",
                      "feed": "Belgian watch", "scraper": True, "reliability": "B", "item_tags": True},
    "own-format": {"title": "Own format", "description": "Read as it is.",
                   "url": "https://own.example.org/", "json": "https://own.example.org/feed.json",
                   "feed": "Own format", "scraper": False, "reliability": "C", "item_tags": False},
}


def _sources(test, saved=None):
    for patcher in (mock.patch.object(web_sources, "SOURCES", SOURCES),
                    mock.patch.object(config, "WEB_SOURCES", saved or {}, create=True)):
        patcher.start()
        test.addCleanup(patcher.stop)


class Defined(unittest.TestCase):
    def test_every_source_says_what_its_row_needs(self):
        for sid, source in web_sources.SOURCES.items():
            with self.subTest(sid):
                read = {"json", "digest"} & set(source)
                self.assertEqual(len(read), 1)
                self.assertEqual(set(source) - read, {"title", "description", "url", "feed", "scraper",
                                                      "reliability", "item_tags"})
                self.assertTrue(source["url"].startswith("https://") and source[read.pop()].startswith("https://"))
                self.assertIn(source["reliability"], misp_store._ADMIRALTY_SOURCE_TAGS)
                self.assertIsInstance(source["scraper"], bool)
                self.assertIsInstance(source["item_tags"], bool)

    def test_belgian_cyber_watch_is_the_first(self):
        source = web_sources.SOURCES["belgian-cyber-watch"]
        self.assertEqual((source["feed"], source["scraper"], source["reliability"], source["item_tags"]),
                         ("BelgianCyberWatch", True, "C", True))

    def test_the_cto_at_ncsc_is_read_from_its_digest(self):
        source = web_sources.SOURCES["cto-at-ncsc"]
        self.assertEqual((source["digest"], source["feed"], source["scraper"], source["item_tags"]),
                         ("https://ctoatncsc.substack.com/feed", "CTOatNCSC", True, True))


class Listed(unittest.TestCase):
    def test_a_source_is_off_at_its_own_rating_until_it_is_saved(self):
        _sources(self)
        row = web_sources.listed()[0]
        self.assertEqual((row["id"], row["enabled"], row["reliability"], row["default_reliability"]),
                         ("belgian-watch", False, "B", "B"))
        self.assertEqual(row["tag"], "scraper:data-collection-source:Belgian watch")

    def test_what_was_saved_is_what_it_reads(self):
        _sources(self, {"belgian-watch": {"enabled": True, "reliability": "D"},
                        "own-format": {"enabled": False, "reliability": ""}})
        self.assertEqual([(r["enabled"], r["reliability"]) for r in web_sources.listed()],
                         [(True, "D"), (False, "")])


class Page(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        for patcher in (
            mock.patch.multiple(config, create=True, DB_FILE=str(Path(tmp.name) / "test.db"),
                                LOG_FILE=str(Path(tmp.name) / "test.log"),
                                MISP_SESSION_REDIRECT_TO_LOGIN=False, MISP_SESSION_COOKIE_NAME="MISP-test"),
            mock.patch.object(collection_sources.misp_session, "refuse_unless_site_admin", return_value=None),
            mock.patch.object(collection_sources.misp_store, "list_collection_sources", return_value=[]),
            mock.patch.object(collection_cache, "start_worker"),
        ):
            patcher.start()
            self.addCleanup(patcher.stop)
        self.client = create_app().test_client()

    def page(self):
        return BeautifulSoup(self.client.get("/config/sources/").get_data(as_text=True), "html.parser")

    def test_each_source_has_a_row(self):
        _sources(self, {"own-format": {"enabled": True, "reliability": ""}})
        rows = self.page().select("#sources-web-sources tr.web-source-row")
        self.assertEqual([r.select_one(".fw-semibold").get_text() for r in rows], ["Belgian watch", "Own format"])
        self.assertEqual([r.select_one("input.web-source-switch").has_attr("checked") for r in rows], [False, True])
        self.assertEqual([r.select_one(".fa-check.text-success") is not None for r in rows], [True, False])

    def test_the_scraper_tick_cannot_be_changed(self):
        _sources(self)
        row = self.page().select_one("#sources-web-sources tr.web-source-row")
        self.assertEqual([i["name"] for i in row.select("input, select")], ["enabled-belgian-watch",
                                                                           "reliability-belgian-watch"])

    def test_a_row_has_its_rating_with_the_default_marked(self):
        _sources(self, {"belgian-watch": {"enabled": True, "reliability": "D"}})
        select = self.page().select_one('select[name="reliability-belgian-watch"]')
        self.assertEqual(select.select_one("option[selected]")["value"], "D")
        self.assertEqual(select.select_one('option[value="B"]').get_text(), "B: Usually reliable (default)")

    def test_its_title_opens_the_site_in_a_tab_of_its_own(self):
        _sources(self)
        title = self.page().select_one("#sources-web-sources tr.web-source-row a.fw-semibold")
        self.assertEqual((title.get_text(), title["href"], title["target"]),
                         ("Belgian watch", "https://watch.example.be/", "_blank"))
        self.assertIn("noopener", title["rel"])

    def test_its_tag_opens_its_events_on_data_collection(self):
        _sources(self)
        row = self.page().select_one("#sources-web-sources tr.web-source-row")
        self.assertIn("Incidents in Belgium.", row.get_text())
        link = row.select_one("a.web-source-tag")
        self.assertEqual(link.get_text(), "scraper:data-collection-source:Belgian watch")
        url = urlsplit(link["href"])
        self.assertEqual((url.path, parse_qs(url.query)),
                         ("/collection/", {"tag": ["scraper:data-collection-source:Belgian watch"]}))

    def test_a_source_with_item_tags_says_so(self):
        _sources(self)
        rows = self.page().select("#sources-web-sources tr.web-source-row")
        self.assertEqual([r.select_one(".web-source-item-tags") is not None for r in rows], [True, False])

    def test_the_domains_to_leave_out_are_in_the_card_form(self):
        _sources(self)
        with mock.patch.object(config, "WEB_SOURCES_BLOCKED_DOMAINS", ["hln.be", "example.org"], create=True):
            field = self.page().select_one('#sources-web-sources textarea[name="WEB_SOURCES_BLOCKED_DOMAINS"]')
        self.assertEqual(field.get_text(), "hln.be\nexample.org")
        self.assertEqual(field.find_parent("form")["action"], "/config/sources/save-web-sources")

    def test_the_queue_settings_are_a_subcard_of_the_scraper_card(self):
        page = self.page()
        card = page.select_one("#sources-scraper")
        self.assertEqual([f["action"] for f in card.select("form")],
                         ["/config/sources/save-scraper", "/config/sources/save-scraper-redis"])
        queue = card.select("form")[1]
        self.assertIn("Manual sources pushing to scraper", queue.get_text())
        self.assertIsNotNone(queue.select_one('input[name="SCRAPER_REDIS_HOST"]'))
        self.assertIsNotNone(queue.select_one("button[data-dirty-save]"))
        self.assertIsNone(page.select_one('a[href="#sources-scraper-redis"]'))

    def test_each_form_of_the_scraper_card_has_its_token(self):
        for form in self.page().select("#sources-scraper form"):
            self.assertIsNotNone(form.select_one('input[name="csrf_token"]'), form["action"])


class Save(unittest.TestCase):
    """The card's save, against a copy of the config file."""

    def setUp(self):
        self.dir = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.dir)
        self.target = self.dir / "__init__.py"
        shutil.copy2("config/__init__.py.example", self.target)
        app = Flask(__name__)
        app.secret_key = "test"
        app.register_blueprint(config_page.bp)
        app.register_blueprint(collection_sources.bp)
        self.client = app.test_client()
        for patcher in (
            mock.patch.object(config_page, "_CONFIG_FILE", self.target),
            mock.patch.object(config_page, "_BACKUP_FILE", self.dir / "backup.py"),
            mock.patch.object(config_page, "importlib"),
            mock.patch.object(config_page.audit, "record"),
            mock.patch.object(config_page.misp_session, "refuse_unless_site_admin", return_value=None),
        ):
            patcher.start()
            self.addCleanup(patcher.stop)

    def saved(self, name="WEB_SOURCES"):
        namespace = {}
        exec(compile(self.target.read_text(), str(self.target), "exec"), namespace)
        return namespace[name]

    def test_each_source_is_saved_with_its_switch_and_rating(self):
        _sources(self, {"gone": {"enabled": True, "reliability": "A"}})
        response = self.client.post("/config/sources/save-web-sources",
                                    data={"enabled-belgian-watch": "true", "reliability-belgian-watch": "A",
                                          "reliability-own-format": "Z"})
        self.assertEqual(response.status_code, 302)
        self.assertTrue(response.headers["Location"].endswith("#sources-web-sources"))
        self.assertEqual(self.saved(), {"belgian-watch": {"enabled": True, "reliability": "A"},
                                        "own-format": {"enabled": False, "reliability": ""}})

    def test_a_source_the_form_does_not_have_keeps_its_own_rating(self):
        """One added to the code while the page was open, so its row was not there."""
        _sources(self)
        self.client.post("/config/sources/save-web-sources", data={"reliability-belgian-watch": "A"})
        self.assertEqual(self.saved()["own-format"], {"enabled": False, "reliability": "C"})

    def test_the_domains_to_leave_out_are_saved_as_bare_domains(self):
        _sources(self)
        self.client.post("/config/sources/save-web-sources",
                         data={"WEB_SOURCES_BLOCKED_DOMAINS": "https://www.hln.be/nieuws/1\n\n HLN.be \n"})
        self.assertEqual(self.saved("WEB_SOURCES_BLOCKED_DOMAINS"), ["www.hln.be", "hln.be"])

    def test_a_form_without_the_domains_keeps_them(self):
        _sources(self)
        with mock.patch.object(config, "WEB_SOURCES_BLOCKED_DOMAINS", ["hln.be"], create=True):
            self.client.post("/config/sources/save-web-sources", data={"enabled-belgian-watch": "true"})
        self.assertEqual(self.saved("WEB_SOURCES_BLOCKED_DOMAINS"), ["hln.be"])

    def test_a_save_of_the_settings_page_keeps_them(self):
        kept = {"belgian-watch": {"enabled": True, "reliability": "A"}}
        _sources(self, kept)
        with mock.patch.object(config, "WEB_SOURCES_BLOCKED_DOMAINS", ["hln.be"], create=True), \
             mock.patch.object(config_page.misp_session, "derive_cookie_name", return_value=""):
            self.client.post("/config", data={"MISP_WEBAPP_URL": getattr(config, "MISP_WEBAPP_URL", "")})
        self.assertEqual(self.saved(), kept)
        self.assertEqual(self.saved("WEB_SOURCES_BLOCKED_DOMAINS"), ["hln.be"])


def _feed(*items):
    return {"version": "https://jsonfeed.org/version/1.1", "title": "A watch", "items": list(items)}


def _item(url, days_ago=0, title="An incident", tags=()):
    published = datetime.now(timezone.utc) - timedelta(days=days_ago)
    return {"id": url[-6:], "url": url, "title": title, "date_published": published.isoformat(), "tags": list(tags)}


def _reply(body):
    reply = mock.create_autospec(requests.Response, instance=True)
    reply.json.return_value = body
    return reply


class ReadItems(unittest.TestCase):
    def read(self, body):
        with mock.patch.object(web_sources.requests, "get", return_value=_reply(body)) as get:
            items = web_sources.read_items(SOURCES["belgian-watch"])
        self.assertEqual(get.call_args.args, ("https://watch.example.be/feed.json",))
        self.assertEqual(get.call_args.kwargs["timeout"], web_sources.READ_TIMEOUT)
        return items

    def test_each_item_with_a_link_once(self):
        items = self.read(_feed({"url": "https://a.example/1", "title": " One ", "date_published": "2026-12-31T14:09:00.000Z"},
                                {"url": "https://a.example/1", "title": "Again"},
                                {"title": "No link"}, "not an item",
                                {"url": "https://a.example/2", "date_published": "yesterday"}))
        self.assertEqual([(i["url"], i["title"]) for i in items], [("https://a.example/1", "One"),
                                                                   ("https://a.example/2", "")])
        self.assertEqual(items[0]["published"], datetime(2026, 12, 31, 14, 9, tzinfo=timezone.utc))
        self.assertIsNone(items[1]["published"])

    def test_the_tags_of_an_item_are_zsazsa_tags_once_each(self):
        items = self.read(_feed({"url": "https://a.example/1",
                                 "tags": ["incident", 'Say "no"', " Two  words ", "Incident", 3, "", " "]},
                                {"url": "https://a.example/2", "tags": "incident"}))
        self.assertEqual(items[0]["tags"], ['zsazsa:web-source-tag="incident"', 'zsazsa:web-source-tag="say no"',
                                            'zsazsa:web-source-tag="two words"', 'zsazsa:web-source-tag="3"'])
        self.assertEqual(items[1]["tags"], [])

    def test_a_source_without_item_tags_has_none(self):
        body = _feed({"url": "https://a.example/1", "tags": ["incident"]})
        with mock.patch.object(web_sources.requests, "get", return_value=_reply(body)):
            self.assertEqual(web_sources.read_items(SOURCES["own-format"])[0]["tags"], [])

    def test_a_feed_without_items_is_refused(self):
        for body in ({"title": "No items"}, {"items": "none"}, ["https://a.example/1"]):
            with self.subTest(body=body), self.assertRaises(ValueError):
                self.read(body)


DIGEST = {"title": "A digest", "description": "A week of stories.", "url": "https://digest.example/",
          "digest": "https://digest.example/feed", "feed": "A digest", "scraper": True, "reliability": "C",
          "item_tags": True}

POST = """
<p>Welcome to the week. <a href="https://forum.example/">Join in</a>.</p>
<ul><li><p><a href="https://gov.example/news">A minister speaks</a> - <strong>Gov</strong> announces</p></li></ul>
<h1>Cyber threat intelligence</h1>
<p>Who is doing what to whom.</p>
<h2>Reporting on Russia</h2>
<h3>A Russian campaign</h3>
<p><strong>A vendor</strong> details this campaign.</p>
<blockquote><p>It began <a href="https://cert.example/advisory">with an advisory</a>.</p></blockquote>
<p><a href="https://vendor.example/campaign">https://vendor.example/campaign</a></p>
<p><a href="https://vendor.example/second">vendor.example/second</a></p>
<h3>Mass exploitation</h3>
<p>It gets its own section.</p>
<ul><li><p><a href="https://one.example/a">One writes about it</a></p></li>
<li><p><a href="https://two.example/b">Two</a> and <a href="https://three.example/c">three</a></p></li></ul>
<h1>Vulnerability</h1>
<h2>A bug in a router</h2>
<p><a href=" https://bug.example/router ">bug.example/router</a></p>
<h2>A story whose link is empty</h2>
<p><a href="">empty</a></p>
<h2>A story whose link has no text</h2>
<p><a href="https://image.example/"><img src="https://image.example/a.png"></a></p>
<h1>Footnotes</h1>
<ul><li><p><a href="https://podcast.example/1">A podcast</a></p></li></ul>
"""


def _rss(*posts):
    items = "".join(f"<item><title>A week</title>{f'<pubDate>{date}</pubDate>' if date else ''}"
                    f"<content:encoded><![CDATA[{html}]]></content:encoded></item>" for date, html in posts)
    return ('<?xml version="1.0"?><rss version="2.0" xmlns:content="http://purl.org/rss/1.0/modules/content/">'
            f"<channel><title>A digest</title>{items}</channel></rss>").encode()


class ReadDigest(unittest.TestCase):
    def read(self, body):
        reply = mock.create_autospec(requests.Response, instance=True)
        reply.content = body
        with mock.patch.object(web_sources.requests, "get", return_value=reply) as get:
            stories = web_sources.read_items(DIGEST)
        self.assertEqual(get.call_args.args, ("https://digest.example/feed",))
        self.assertEqual(get.call_args.kwargs["timeout"], web_sources.READ_TIMEOUT)
        return stories

    def test_each_story_under_its_heading_or_in_a_list_with_its_section(self):
        stories = self.read(_rss(("Sat, 26 Dec 2026 08:43:13 GMT", POST)))
        self.assertEqual([(s["url"], s["title"], s["tags"]) for s in stories], [
            ("https://vendor.example/campaign", "A Russian campaign",
             ['zsazsa:web-source-tag="cyber threat intelligence"']),
            ("https://one.example/a", "One writes about it", ['zsazsa:web-source-tag="cyber threat intelligence"']),
            ("https://bug.example/router", "A bug in a router", ['zsazsa:web-source-tag="vulnerability"']),
        ])

    def test_a_story_is_dated_by_its_post_and_read_once(self):
        stories = self.read(_rss(("Sat, 26 Dec 2026 08:43:13 GMT", POST), ("Sat, 19 Dec 2026 08:27:29 -0000", POST),
                                 ("", '<h1>Defence</h1><h2>Undated</h2><p><a href="https://x.example/">x.example</a></p>')))
        self.assertEqual(len(stories), 4)
        self.assertEqual({s["published"] for s in stories[:3]}, {datetime(2026, 12, 26, 8, 43, 13, tzinfo=timezone.utc)})
        self.assertIsNone(stories[3]["published"])

    def test_a_date_without_a_time_zone_is_utc(self):
        stories = self.read(_rss(("Sat, 19 Dec 2026 08:27:29 -0000", POST)))
        self.assertEqual(stories[0]["published"], datetime(2026, 12, 19, 8, 27, 29, tzinfo=timezone.utc))

    def test_a_feed_that_is_not_rss_is_refused(self):
        for body in (b"<rss><channel>", b'{"items": []}', b'<feed xmlns="http://www.w3.org/2005/Atom"/>'):
            with self.subTest(body=body), self.assertRaises(ValueError):
                self.read(body)


class Run(unittest.TestCase):
    """A run against a temporary database, with the feed and Redis stubbed."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.published = []
        self.receivers = 1
        self.scraper_has = {}
        self.misp = mock.create_autospec(PyMISP, instance=True)
        self.misp.search.side_effect = self._scraper_search
        self.misp.tag.return_value = {"saved": True}
        self.feed = _feed(_item("https://news.example.be/a", tags=["incident"]), _item("https://news.example.be/b", days_ago=2),
                          _item("https://news.example.be/old", days_ago=30), _item("http://internal.example/c"))
        for patcher in (
            # Not this install's settings: the age and the domains decide what is sent.
            mock.patch.multiple(config, create=True, DB_FILE=str(Path(tmp.name) / "test.db"),
                                WEB_SOURCES={"belgian-watch": {"enabled": True, "reliability": "B"},
                                             "own-format": {"enabled": True, "reliability": "C"}},
                                WEB_SOURCES_BLOCKED_DOMAINS=[], ANALYSER_MAX_EVENT_AGE_DAYS=7),
            mock.patch.object(web_sources, "SOURCES", SOURCES),
            mock.patch.object(web_sources.requests, "get", side_effect=lambda *a, **k: _reply(self.feed)),
            mock.patch.object(newsletter_ingest, "is_safe_public_url", side_effect=lambda url: "internal" not in url),
            mock.patch.object(newsletter_ingest.scraper_queue, "publish", side_effect=self._publish),
            mock.patch.object(misp_store, "_scraper_misp", return_value=self.misp),
        ):
            patcher.start()
            self.addCleanup(patcher.stop)
        db.init_db()

    def _publish(self, message):
        self.published.append(message)
        return self.receivers

    def _scraper_search(self, **kwargs):
        """The link search of the scraper, by its normalised link, as MISP has it
        and with its event as PyMISP gives it."""
        self.assertEqual((kwargs["controller"], kwargs["type_attribute"], kwargs["tags"]),
                         ("attributes", "link", [config.SCRAPER_MARKER_TAG]))
        found = []
        for url, uuid in self.scraper_has.items():
            if url in kwargs["value"]:
                attribute = MISPAttribute()
                attribute.from_dict(type="link", category="External analysis", value=url, comment="Blog URL")
                attribute.Event = MISPEvent()
                attribute.Event.from_dict(info="An article", uuid=uuid)
                found.append(attribute)
        return found

    def _outcomes(self):
        with db.row_connection() as conn:
            return {row["url"]: row["outcome"] for row in conn.execute("SELECT url, outcome FROM web_source_urls")}

    def test_each_recent_item_goes_to_the_scraper_under_the_source_and_all_web_sources(self):
        result = web_sources.run("schedule", triggered_by="cli")
        self.assertEqual([m["link"] for m in self.published], ["https://news.example.be/a", "https://news.example.be/b"])
        self.assertEqual({(m["feed"], m["feed_title"]) for m in self.published}, {("Belgian watch", "Belgian watch")})
        self.assertEqual(self.published[0]["feed_tags"], ["scraper:data-collection-source:web-source",
                                                          'zsazsa:web-source-tag="incident"',
                                                          'admiralty-scale:source-reliability="b"'])
        self.assertEqual(self.published[1]["feed_tags"], ["scraper:data-collection-source:web-source",
                                                          'admiralty-scale:source-reliability="b"'])
        self.assertEqual(self.published[0]["title"], "An incident")
        self.assertEqual(self.published[1]["published"], self.feed["items"][1]["date_published"][:10])
        self.assertEqual(result["sources"], {"belgian-watch": {"items": 3, "older": 1, "left_out": 0, "known": 0,
                                                               "sent": 2, "tagged": 0, "refused": 1, "failed": 0}})
        self.assertEqual(result["message"], "Belgian watch: 3 recent items, 0 seen before, 2 sent to the scraper,"
                                             " 1 refused.")

    def test_only_the_sources_switched_on_whose_links_go_to_the_scraper_are_read(self):
        """Own format is on, but nothing reads a source that is not for the scraper yet."""
        with mock.patch.object(config, "WEB_SOURCES", {"own-format": {"enabled": True}}):
            self.assertEqual(web_sources.run("schedule", triggered_by="cli")["message"],
                             "No web source is switched on.")
        self.assertEqual(self.published, [])

    def test_a_link_is_sent_once(self):
        web_sources.run("schedule", triggered_by="cli")
        self.feed["items"].append(_item("https://news.example.be/new"))
        self.published.clear()
        result = web_sources.run("schedule", triggered_by="cli")
        self.assertEqual([m["link"] for m in self.published], ["https://news.example.be/new"])
        self.assertEqual(result["sources"]["belgian-watch"]["known"], 3)

    def test_an_article_the_scraper_has_is_tagged_rather_than_sent(self):
        self.scraper_has = {"https://news.example.be/a": "event-a"}
        result = web_sources.run("schedule", triggered_by="cli")
        self.assertEqual([m["link"] for m in self.published], ["https://news.example.be/b"])
        self.assertEqual([c.args + (c.kwargs["local"],) for c in self.misp.tag.call_args_list], [
            ("event-a", "scraper:data-collection-source:web-source", True),
            ("event-a", 'zsazsa:web-source-tag="incident"', True),
            ("event-a", "scraper:data-collection-source:Belgian watch", True),
        ])
        self.assertEqual(self._outcomes(), {"https://news.example.be/a": "tagged", "https://news.example.be/b": "sent",
                                            "http://internal.example/c": "refused"})
        self.assertIn(", 1 the scraper already had and tagged", result["message"])
        self.misp.tag.reset_mock()
        web_sources.run("schedule", triggered_by="cli")
        self.misp.tag.assert_not_called()

    def test_an_event_that_could_not_be_tagged_is_tried_again(self):
        self.scraper_has = {"https://news.example.be/a": "event-a"}
        self.misp.tag.return_value = {"errors": "no permission"}
        with self.assertLogs(web_sources.logger, "WARNING"):
            result = web_sources.run("schedule", triggered_by="cli")
        self.assertEqual(result["sources"]["belgian-watch"]["failed"], 1)
        self.assertIn(", 1 to try again", result["message"])
        self.assertNotIn("https://news.example.be/a", self._outcomes())
        self.misp.tag.return_value = {"saved": True}
        web_sources.run("schedule", triggered_by="cli")
        self.assertEqual(self._outcomes()["https://news.example.be/a"], "tagged")

    def test_when_the_scraper_redis_does_not_answer_the_rest_waits_for_the_next_run(self):
        """Each link would wait out the connection timeout in turn: five
        minutes for a week of CTO at NCSC, every hour."""
        self.scraper_has = {"https://news.example.be/b": "event-b"}
        self.feed["items"].append(_item("https://news.example.be/d"))
        newsletter_ingest.scraper_queue.publish.side_effect = OSError("timed out")
        with self.assertLogs(newsletter_ingest.logger, "WARNING") as logs:
            result = web_sources.run("schedule", triggered_by="cli")
        self.assertEqual(newsletter_ingest.scraper_queue.publish.call_count, 1)
        self.assertEqual(len(logs.records), 1)
        counts = result["sources"]["belgian-watch"]
        self.assertEqual((counts["sent"], counts["tagged"], counts["failed"]), (0, 1, 3))
        self.assertEqual(self._outcomes(), {"https://news.example.be/b": "tagged"})

    def test_a_scraper_misp_that_cannot_say_what_it_has_fails_the_run_and_sends_nothing(self):
        self.misp.search.side_effect = None
        self.misp.search.return_value = {"errors": "boom"}
        with self.assertRaises(RuntimeError):
            web_sources.run("schedule", triggered_by="cli")
        self.assertEqual(self.published, [])
        self.assertEqual(db.get_latest_pipeline_run(web_sources.ACTION)["status"], "failed")

    def test_a_site_left_out_is_not_sent_nor_its_subdomains(self):
        self.feed["items"] = [_item("https://www.hln.be/a"), _item("https://hln.be/b"), _item("https://nothln.be/c")]
        with mock.patch.object(config, "WEB_SOURCES_BLOCKED_DOMAINS", ["HLN.be"], create=True):
            result = web_sources.run("schedule", triggered_by="cli")
        self.assertEqual([m["link"] for m in self.published], ["https://nothln.be/c"])
        self.assertEqual(result["message"], "Belgian watch: 3 recent items, 2 on a site left out, 0 seen before,"
                                            " 1 sent to the scraper.")
        self.assertEqual(list(self._outcomes()), ["https://nothln.be/c"])

    def test_a_link_that_is_no_address_is_refused_without_failing_the_run(self):
        def checked(url):
            # The real check for the link that is no address: it refuses it before any lookup.
            return net_safety.is_safe_public_url(url) if url.startswith("http://[") else True

        self.feed["items"] = [_item("http://[abc/1"), _item("https://news.example.be/a")]
        with mock.patch.object(newsletter_ingest, "is_safe_public_url", side_effect=checked):
            result = web_sources.run("schedule", triggered_by="cli")
        self.assertEqual([m["link"] for m in self.published], ["https://news.example.be/a"])
        self.assertEqual(self._outcomes()["http://[abc/1"], "refused")
        self.assertEqual(result["sources"]["belgian-watch"]["refused"], 1)

    def test_a_link_nothing_took_is_sent_again(self):
        self.receivers = 0
        self.assertEqual(web_sources.run("schedule", triggered_by="cli")["sources"]["belgian-watch"]["failed"], 2)
        self.receivers = 1
        self.published.clear()
        web_sources.run("schedule", triggered_by="cli")
        self.assertEqual([m["link"] for m in self.published], ["https://news.example.be/a", "https://news.example.be/b"])

    def test_a_source_without_a_rating_sends_none(self):
        with mock.patch.object(config, "WEB_SOURCES", {"belgian-watch": {"enabled": True, "reliability": ""}}):
            web_sources.run("schedule", triggered_by="cli")
        self.assertEqual(self.published[1]["feed_tags"], ["scraper:data-collection-source:web-source"])

    def test_a_source_that_cannot_be_read_is_reported(self):
        with mock.patch.object(web_sources.requests, "get", side_effect=requests.ConnectionError("refused")), \
             self.assertLogs(web_sources.logger, "WARNING"):
            result = web_sources.run("schedule", triggered_by="cli")
        self.assertEqual(result["message"], "Belgian watch: could not be read.")
        self.assertEqual(self.published, [])

    def test_the_run_is_in_the_run_log_and_holds_the_lock(self):
        web_sources.run("schedule", triggered_by="cli")
        last = db.get_latest_pipeline_run(web_sources.ACTION)
        self.assertEqual((last["status"], last["triggered_by"]), ("completed", "cli"))
        self.assertIsNone(run_lock.holder(web_sources.ACTION))
        token, _ = run_lock.acquire(web_sources.ACTION, "Web sources", "someone", name=web_sources.ACTION)
        self.addCleanup(run_lock.release, token, name=web_sources.ACTION)
        with self.assertRaises(web_sources.Busy):
            web_sources.run("schedule", triggered_by="cli")


class Runner(unittest.TestCase):
    def main(self, sources, scraper=True, fails=None):
        with mock.patch.object(run_web_sources, "setup_logging"), \
             mock.patch.object(run_web_sources, "init_db"), \
             mock.patch.object(web_sources, "to_read", return_value=sources), \
             mock.patch.object(run_web_sources, "scraper_enabled", return_value=scraper), \
             mock.patch.object(web_sources, "run", side_effect=fails) as run:
            return run_web_sources.main(), run

    def test_nothing_runs_without_a_source_switched_on(self):
        code, run = self.main([])
        self.assertEqual(code, 0)
        run.assert_not_called()

    def test_a_source_switched_on_without_a_scraper_is_an_error(self):
        with self.assertLogs(run_web_sources.logger, "WARNING"):
            code, run = self.main([{"id": "belgian-watch"}], scraper=False)
        self.assertEqual(code, 1)
        run.assert_not_called()

    def test_a_source_switched_on_is_read(self):
        code, run = self.main([{"id": "belgian-watch"}])
        self.assertEqual(code, 0)
        run.assert_called_once_with("schedule", triggered_by="cli")

    def test_a_run_already_going_is_no_error(self):
        with self.assertLogs(run_web_sources.logger, "INFO") as logs:
            code, _run = self.main([{"id": "belgian-watch"}], fails=web_sources.Busy("already being read"))
        self.assertEqual(code, 0)
        self.assertEqual([r.levelname for r in logs.records], ["INFO"])

    def test_a_run_that_fails_is_an_error(self):
        with self.assertLogs(run_web_sources.logger, "ERROR"):
            code, _run = self.main([{"id": "belgian-watch"}], fails=RuntimeError("the scraper MISP could not be searched"))
        self.assertEqual(code, 1)


if __name__ == "__main__":
    unittest.main()
