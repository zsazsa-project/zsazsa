"""The list of sites the scraper collected from, behind "Sources seen" on the
scraper card of the Collection sources page.

A site is counted from the primary data collection source tag of each scraper
event of the last thirty days. An event the scraper tagged with an HTTP error
is left out, as no article came from it. The link is only there when the
scraper is configured.

    python -m unittest tests.test_scraper_seen_sources
"""

import tempfile
import unittest
from datetime import date, timedelta
from pathlib import Path
from unittest import mock

from bs4 import BeautifulSoup
from pymisp import MISPEvent, PyMISP

import config as _config
from webapp import collection_cache, create_app, misp_store
from webapp.routes import collection_sources


def _event(*tags):
    event = MISPEvent()
    event.info = "Scraped article"
    for tag in tags:
        event.add_tag(tag)
    return event


class Counting(unittest.TestCase):
    def _seen(self, events):
        misp = mock.create_autospec(PyMISP, instance=True)
        misp.search.return_value = events
        with mock.patch.object(misp_store, "_scraper_misp", return_value=misp), \
             mock.patch.object(_config, "SCRAPER_MARKER_TAG", 'zsazsa:source="misp-scraper"', create=True):
            result = misp_store.scraper_seen_sources(30)
        return result, misp

    def test_each_site_is_listed_once_with_its_events_sorted_by_name(self):
        result, _misp = self._seen([
            _event("scraper:primary-data-collection-source:thehackernews.com"),
            _event("scraper:primary-data-collection-source:Darkreading.com"),
            _event("scraper:primary-data-collection-source:thehackernews.com"),
        ])
        self.assertEqual(result, [{"source": "Darkreading.com", "n": 1}, {"source": "thehackernews.com", "n": 2}])

    def test_an_event_with_an_http_error_is_left_out(self):
        result, _misp = self._seen([
            _event("scraper:primary-data-collection-source:bleepingcomputer.com", "misp-scraper:HTTP=403"),
            _event("scraper:primary-data-collection-source:sans.edu"),
        ])
        self.assertEqual(result, [{"source": "sans.edu", "n": 1}])

    def test_it_searches_the_marker_tag_over_the_window_with_local_tags(self):
        _result, misp = self._seen([])
        kwargs = misp.search.call_args.kwargs
        self.assertEqual(kwargs["tags"], ['zsazsa:source="misp-scraper"'])
        self.assertEqual(kwargs["date_from"], (date.today() - timedelta(days=30)).isoformat())
        self.assertFalse(kwargs["excludeLocalTags"])

    def test_a_failed_search_raises(self):
        misp = mock.create_autospec(PyMISP, instance=True)
        misp.search.return_value = {"errors": "boom"}
        with mock.patch.object(misp_store, "_scraper_misp", return_value=misp):
            with self.assertRaises(RuntimeError):
                misp_store.scraper_seen_sources(30)

    def test_a_search_that_stops_after_its_first_page_raises_rather_than_counting_part(self):
        misp = mock.create_autospec(PyMISP, instance=True)
        misp.search.side_effect = [[_event("scraper:primary-data-collection-source:sans.edu")] * 2,
                                   {"errors": "timeout"}]
        with mock.patch.object(misp_store, "_scraper_misp", return_value=misp), \
             mock.patch.object(misp_store, "_SEARCH_PAGE_SIZE", 2):
            with self.assertRaises(RuntimeError):
                misp_store.scraper_seen_sources(30)


class Page(unittest.TestCase):
    def _client(self, tmp, enabled):
        stack = [
            mock.patch.multiple(_config, create=True, DB_FILE=str(Path(tmp) / "test.db"),
                                LOG_FILE=str(Path(tmp) / "test.log"),
                                MISP_SESSION_REDIRECT_TO_LOGIN=False, MISP_SESSION_COOKIE_NAME="MISP-test"),
            mock.patch.object(collection_sources.misp_session, "refuse_unless_site_admin", return_value=None),
            mock.patch.object(collection_sources.misp_store, "list_collection_sources", return_value=[]),
            mock.patch.object(collection_sources, "scraper_enabled", return_value=enabled),
            mock.patch.object(collection_cache, "start_worker"),
        ]
        for patch in stack:
            patch.start()
            self.addCleanup(patch.stop)
        return create_app().test_client()

    def test_the_link_is_on_the_scraper_card_only_when_the_scraper_is_configured(self):
        for enabled in (True, False):
            with self.subTest(enabled=enabled), tempfile.TemporaryDirectory() as tmp:
                page = BeautifulSoup(self._client(tmp, enabled).get("/config/sources/").get_data(as_text=True),
                                     "html.parser")
                link = page.select_one("#sources-scraper #scraper-seen-sources-btn")
                self.assertEqual(link is not None, enabled)

    def test_the_route_returns_the_sites(self):
        sites = [{"source": "sans.edu", "n": 3}]
        with tempfile.TemporaryDirectory() as tmp:
            client = self._client(tmp, True)
            with mock.patch.object(collection_sources.misp_store, "scraper_seen_sources", return_value=sites):
                data = client.get("/config/sources/scraper-seen-sources").get_json()
        self.assertEqual(data, {"sources": sites, "days": 30, "error": None})

    def test_without_a_scraper_nothing_is_searched(self):
        with tempfile.TemporaryDirectory() as tmp:
            client = self._client(tmp, False)
            with mock.patch.object(collection_sources.misp_store, "scraper_seen_sources") as seen:
                data = client.get("/config/sources/scraper-seen-sources").get_json()
        seen.assert_not_called()
        self.assertEqual(data["sources"], [])
        self.assertTrue(data["error"])

    def test_a_failed_search_is_an_error_not_an_empty_list(self):
        with tempfile.TemporaryDirectory() as tmp:
            client = self._client(tmp, True)
            with mock.patch.object(collection_sources.misp_store, "scraper_seen_sources",
                                   side_effect=RuntimeError("down")), \
                 self.assertLogs(collection_sources.logger, "WARNING"):
                response = client.get("/config/sources/scraper-seen-sources")
        self.assertEqual(response.status_code, 502)
        self.assertTrue(response.get_json()["error"])


if __name__ == "__main__":
    unittest.main()
