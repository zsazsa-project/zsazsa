"""A refresh triggered from the collection page reports as a background job.

The sweep runs on the cache worker thread, so the job it reports into is handed
over through trigger_refresh rather than started by the request. It drops the
cached events of a manual source that was deleted, renamed or switched off, so
a scope preview no longer links to them, but only when the registry of manual
sources was read in full.

    python -m unittest tests.test_collection_cache_sweep
"""

import os
import tempfile
import unittest
from types import SimpleNamespace
from unittest import mock

from flask import Flask
from pymisp import PyMISP

from webapp import collection_cache, job_store, misp_store
from webapp.routes import data_collection


def _sources(with_manual=True):
    return [{"id": "a", "label": "Source A"}, {"id": "b", "label": "Source B"}]


class Sweep(unittest.TestCase):
    def setUp(self):
        # Answering None for every Redis command keeps the jobs these tests
        # create in job_store's in-memory fallback. Without this they land in
        # the Redis the app is using and show up in its Background jobs panel.
        # The sweep also reads the indicator statistics of every configured
        # server, which would reach this install's MISP, its partners and its cache,
        # and looks up the addresses in this install's cache at ip.circl.lu.
        # The manual sources would be read from this install's MISP, and the
        # pruning that follows would act on this install's cache.
        for patcher in (mock.patch.object(job_store, "_command", return_value=None),
                        mock.patch.object(collection_cache, "refresh_indicator_stats"),
                        mock.patch.object(collection_cache, "refresh_extractions"),
                        mock.patch.object(collection_cache, "refresh_campaigns"),
                        mock.patch.object(collection_cache, "locate_ips"),
                        mock.patch.object(collection_cache, "_manual_sources", return_value=[]),
                        mock.patch.object(collection_cache, "_forget_removed_sources")):
            patcher.start()
            self.addCleanup(patcher.stop)
        self.addCleanup(job_store._memory.clear)
        self.addCleanup(collection_cache._pending_jobs.clear)

    def _sweep_with(self, outcomes):
        job = job_store.create_job("collection-refresh", label="Refresh collection cache")
        collection_cache._pending_jobs.append(job["id"])
        with mock.patch.object(collection_cache, "_build_sources", _sources), \
             mock.patch.object(collection_cache, "refresh_source", side_effect=outcomes):
            collection_cache._sweep()
        return job_store.get_job(job["id"])

    def test_job_completes_with_what_was_fetched(self):
        job = self._sweep_with([
            {"events": 38, "new": 2, "error": ""},
            {"events": 5, "new": 0, "error": ""},
        ])
        self.assertEqual(job["status"], "completed")
        self.assertEqual(job["result"], {"events": 43, "new": 2, "sources": 2, "failures": 0})
        self.assertIn("43 event(s)", job["message"])

    def test_one_failing_source_is_logged_but_does_not_fail_the_job(self):
        """A source with no API key is a standing condition. Failing the job over
        it would leave the top bar red after every single refresh."""
        job = self._sweep_with([
            {"events": 38, "new": 0, "error": ""},
            {"events": 0, "new": 0, "error": "No URL or API key configured"},
        ])
        self.assertEqual(job["status"], "completed")
        self.assertEqual(job["result"]["failures"], 1)
        self.assertIn("1 source(s) failed", job["message"])
        self.assertTrue(any("No URL or API key configured" in entry["message"]
                            for entry in job["log"]))

    def test_job_fails_when_no_source_could_be_read(self):
        job = self._sweep_with([
            {"events": 0, "new": 0, "error": "Connection refused"},
            {"events": 0, "new": 0, "error": "No URL or API key configured"},
        ])
        self.assertEqual(job["status"], "failed")
        self.assertEqual(job["result"]["failures"], 2)

    def test_sweep_without_a_waiting_job_touches_no_job(self):
        with mock.patch.object(collection_cache, "_build_sources", _sources), \
             mock.patch.object(collection_cache, "refresh_source",
                               return_value={"events": 1, "new": 0, "error": ""}), \
             mock.patch.object(job_store, "update_job") as update:
            collection_cache._sweep()
        update.assert_not_called()

    def test_job_fails_when_the_source_list_cannot_be_read(self):
        """The manual sources come from MISP, so building the list can fail."""
        job = job_store.create_job("collection-refresh", label="Refresh collection cache")
        collection_cache._pending_jobs.append(job["id"])
        with mock.patch.object(collection_cache, "_build_sources",
                               side_effect=RuntimeError("MISP unreachable")):
            with self.assertRaises(RuntimeError):
                collection_cache._sweep()

        job = job_store.get_job(job["id"])
        self.assertEqual(job["status"], "failed")
        self.assertIn("MISP unreachable", job["message"])

    def test_every_job_queued_during_one_sweep_gets_an_answer(self):
        """Two clicks in a row must not leave the first job hanging."""
        first = job_store.create_job("collection-refresh", label="Refresh collection cache")
        second = job_store.create_job("collection-refresh", label="Refresh collection cache")
        collection_cache._pending_jobs.extend([first["id"], second["id"]])
        with mock.patch.object(collection_cache, "_build_sources", _sources), \
             mock.patch.object(collection_cache, "refresh_source",
                               return_value={"events": 1, "new": 1, "error": ""}):
            collection_cache._sweep()

        for job in (job_store.get_job(first["id"]), job_store.get_job(second["id"])):
            self.assertEqual(job["status"], "completed")


class RemovedManualSource(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        tmp.close()
        self.addCleanup(os.unlink, tmp.name)
        for patcher in (mock.patch.object(collection_cache, "_DB_FILE", tmp.name),
                        mock.patch.object(collection_cache, "_build_sources", return_value=[]),
                        mock.patch.object(collection_cache, "refresh_source",
                                          return_value={"events": 0, "new": 0, "error": ""}),
                        mock.patch.object(collection_cache, "scraper_enabled", return_value=True),
                        mock.patch.object(collection_cache, "refresh_indicator_stats"),
                        mock.patch.object(collection_cache, "refresh_extractions"),
                        mock.patch.object(collection_cache, "refresh_campaigns"),
                        mock.patch.object(collection_cache, "locate_ips")):
            patcher.start()
            self.addCleanup(patcher.stop)
        collection_cache.init_db()
        with collection_cache._db() as conn:
            for source_id, uuid in (("manual-matrix", "u1"), ("manual-matrix-csirts-network", "u2")):
                conn.execute("INSERT INTO events (source_id, uuid, info, date, tags, galaxy_names)"
                             " VALUES (?, ?, 'entry', '2026-11-01', '[]', '[]')", (source_id, uuid))
                conn.execute("INSERT INTO source_status (source_id, error) VALUES (?, '')", (source_id,))

    def _sweep(self, registry):
        with mock.patch.object(misp_store, "list_collection_sources", **registry):
            collection_cache._sweep()
        return set(collection_cache.cached_source_ids())

    def test_the_rows_of_a_source_no_longer_in_the_registry_go(self):
        matrix = SimpleNamespace(name="Matrix", enabled=True)
        self.assertEqual(self._sweep({"return_value": [matrix]}), {"manual-matrix"})
        self.assertNotIn("manual-matrix-csirts-network", collection_cache.get_source_status())

    def test_a_source_switched_off_goes_too(self):
        matrix = SimpleNamespace(name="Matrix", enabled=False)
        self.assertEqual(self._sweep({"return_value": [matrix]}), set())

    def test_nothing_goes_when_the_registry_cannot_be_read(self):
        with self.assertLogs("webapp.collection_cache", "WARNING"):
            kept = self._sweep({"side_effect": RuntimeError("MISP unreachable")})
        self.assertEqual(kept, {"manual-matrix", "manual-matrix-csirts-network"})

    def test_the_sweep_still_answers_its_job_when_the_cache_cannot_be_read(self):
        # The job stays in job_store's memory, out of the Redis the analysts see.
        patcher = mock.patch.object(job_store, "_command", return_value=None)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.addCleanup(job_store._memory.clear)
        job = job_store.create_job("collection-refresh", label="Refresh collection cache")
        collection_cache._pending_jobs.append(job["id"])
        self.addCleanup(collection_cache._pending_jobs.clear)
        with mock.patch.object(collection_cache, "_db", side_effect=RuntimeError("disk I/O error")), \
             self.assertLogs("webapp.collection_cache", "WARNING"):
            self._sweep({"return_value": []})
        self.assertEqual(job_store.get_job(job["id"])["status"], "completed")

    def test_a_registry_read_only_in_part_raises_for_the_sweep(self):
        """A search that stops after its first page would otherwise list some
        sources and have the sweep drop the rest."""
        misp = mock.create_autospec(PyMISP, instance=True)
        misp.search.side_effect = [[object()] * 3, {"errors": "timeout"}]
        with mock.patch.object(misp_store, "_misp", return_value=misp), \
             mock.patch.object(misp_store, "_SEARCH_PAGE_SIZE", 3):
            with self.assertRaises(RuntimeError):
                misp_store.list_collection_sources(strict=True)

    def test_other_callers_still_get_an_empty_list_from_a_failed_registry_search(self):
        misp = mock.create_autospec(PyMISP, instance=True)
        misp.search.return_value = {"errors": "timeout"}
        with mock.patch.object(misp_store, "_misp", return_value=misp):
            self.assertEqual(misp_store.list_collection_sources(), [])


class RefreshRoute(unittest.TestCase):
    """The other half: what the collection page gets back when it asks."""

    def setUp(self):
        app = Flask(__name__)
        app.config["TESTING"] = True
        app.register_blueprint(data_collection.bp, url_prefix="/collection")
        self.client = app.test_client()

    def test_a_click_is_tracked_and_the_page_gets_the_job_id(self):
        with mock.patch.object(job_store, "create_job", return_value={"id": "job-42"}), \
             mock.patch.object(collection_cache, "trigger_refresh", return_value=True) as trigger:
            reply = self.client.post("/collection/refresh").get_json()
        self.assertEqual(reply["job_id"], "job-42")
        trigger.assert_called_once_with("job-42")

    def test_the_countdown_refresh_stays_untracked(self):
        with mock.patch.object(job_store, "create_job") as create, \
             mock.patch.object(collection_cache, "trigger_refresh", return_value=True):
            reply = self.client.post("/collection/refresh", data={"auto": "1"}).get_json()
        self.assertEqual(reply["job_id"], "")
        create.assert_not_called()

    def test_a_dead_worker_fails_the_job_it_just_created(self):
        with mock.patch.object(job_store, "create_job", return_value={"id": "job-43"}), \
             mock.patch.object(job_store, "update_job") as update, \
             mock.patch.object(collection_cache, "trigger_refresh", return_value=False):
            reply = self.client.post("/collection/refresh")
        self.assertEqual(reply.status_code, 503)
        self.assertEqual(update.call_args.kwargs["status"], "failed")


if __name__ == "__main__":
    unittest.main()
