"""The data collection page and its "reject excluded titles" action see every
cached event, not only the 2000 newest.

Both read the cache with a fixed cap of 2000 events across all sources. Rejected
events count towards it, so with a scraper limit of 3000 the newest rejected
events filled the cap and older events that were still open never reached the
page. The cache is already bounded by each source's own limit, so the cap is
gone. Uses a throwaway cache and app database.

    python -m unittest tests.test_collection_all_events
"""

import json
import tempfile
import unittest
import uuid
from pathlib import Path
from unittest import mock

import requests

import config
from webapp import collection_cache, create_app, job_store, misp_store
from webapp.routes import data_collection

REJECTED = collection_cache.WORKFLOW_REJECTED_TAG
OLD_OPEN = str(uuid.UUID(int=1))
OLD_EXCLUDED = str(uuid.UUID(int=2))
SOURCES = [{"id": "scraper", "kind": "scraper", "label": "MISP scraper", "url": ""}]


def _cache(*events):
    """Write (uuid, info, date, tags) rows in one go: one connection each is
    seconds for two thousand."""
    with collection_cache._db() as conn:
        conn.executemany("INSERT INTO events (source_id, uuid, event_id, info, date, tags) VALUES (?, ?, ?, ?, ?, ?)",
                         [("scraper", u, u, info, date, json.dumps(tags)) for u, info, date, tags in events])


class AllCachedEvents(unittest.TestCase):
    def setUp(self):
        def no_network(*args, **kwargs):
            raise requests.ConnectionError("tests run offline")

        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        for patcher in (
            mock.patch("requests.adapters.HTTPAdapter.send", no_network),
            mock.patch.object(collection_cache, "_DB_FILE", str(Path(tmp.name) / "cache.db")),
            mock.patch.object(config, "DB_FILE", str(Path(tmp.name) / "test.db"), create=True),
            mock.patch.object(config, "LOG_FILE", str(Path(tmp.name) / "test.log"), create=True),
            mock.patch.object(config, "MISP_SESSION_REDIRECT_TO_LOGIN", False),
            mock.patch.object(config, "DAILY_BRIEFING_TITLE_EXCLUSIONS", ["webinar"], create=True),
            mock.patch.object(collection_cache, "start_worker"),
            mock.patch.object(job_store, "_command", return_value=None),
            mock.patch.object(data_collection._matching, "get_requirements", return_value=([], [])),
            mock.patch.object(misp_store, "list_collection_sources", return_value=[]),
            mock.patch.object(misp_store, "list_briefings", return_value=[]),
            mock.patch.object(data_collection, "_sources", return_value=SOURCES),
        ):
            patcher.start()
            self.addCleanup(patcher.stop)
        collection_cache.init_db()
        # 2000 newer events an analyst rejected, then two older ones: one still
        # open, one with an excluded title that is rejected already.
        _cache(*[(str(uuid.UUID(int=1000 + i)), f"Article {i}", "2026-11-20", [REJECTED]) for i in range(2000)],
               (OLD_OPEN, "Older advisory", "2026-09-01", []),
               (OLD_EXCLUDED, "Weekly webinar", "2026-09-01", [REJECTED]))
        self.client = create_app().test_client()

    def test_an_open_event_behind_2000_rejected_ones_is_on_the_page(self):
        html = self.client.get("/collection/rows").get_data(as_text=True)
        self.assertTrue(f'data-uuid="{OLD_OPEN}"' in html, "the older open event is not on the page")

    def test_reject_excluded_titles_finds_an_event_behind_2000_others(self):
        with self.client.session_transaction() as session:
            session["_csrf_token"] = "tok"
        reply = self.client.post("/collection/bulk-reject-excluded", json={}, headers={"X-CSRF-Token": "tok"})
        self.assertEqual(reply.status_code, 200)
        data = reply.get_json()
        self.assertEqual((data["already_rejected"], data["rejected"], data["errors"]), (1, 0, 0))


if __name__ == "__main__":
    unittest.main()
