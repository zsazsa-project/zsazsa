"""Tests for the background job store's Redis / in-memory fallback.

The store keeps jobs in Redis and falls back to memory when it is unreachable.
The two copies have to stay in step, or a job written during an outage outlives
the Redis one and reappears on the next blip. A stalled entry that no worker in
this process is on can be removed, from Abandoned and from All in the panel. A
job that completed with errors is flagged for the panel, and one a restart left
running does not block the next job on its record.

    python -m unittest tests.test_job_store
"""

import contextlib
import json
import os
import re
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from flask import Flask

import config
from webapp import job_store
from webapp.routes import dashboard


class FakeRedis:
    """Just enough of the hash commands job_store issues, with an on/off switch."""

    def __init__(self):
        self.up = True
        self.hash = {}

    def __call__(self, *args):
        if not self.up:
            return None
        command = args[0]
        if command == "HSET":
            self.hash[args[2]] = args[3]
            return 1
        if command == "HGET":
            return self.hash.get(args[2])
        if command == "HDEL":
            return 1 if self.hash.pop(args[2], None) is not None else 0
        if command == "HGETALL":
            flat = []
            for field, value in self.hash.items():
                flat += [field, value]
            return flat
        return 1


class MemoryFallback(unittest.TestCase):
    def setUp(self):
        self.redis = FakeRedis()
        job_store._memory.clear()
        patcher = mock.patch.object(job_store, "_command", side_effect=self.redis)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.addCleanup(job_store._memory.clear)

    def test_jobs_are_kept_in_memory_while_redis_is_down(self):
        self.redis.up = False
        job_store.create_job("analyser", "run")
        self.assertEqual(len(job_store.list_jobs()), 1)

    def test_a_forgotten_job_does_not_come_back_after_an_outage(self):
        self.redis.up = False
        job = job_store.create_job("analyser", "run")   # lands in memory

        self.redis.up = True
        job_store.update_job(job["id"], status="completed")
        job_store.forget_job(job["id"])

        self.redis.up = False
        self.assertEqual(job_store.list_jobs(), [])

    def test_redis_becomes_the_record_once_it_is_back(self):
        self.redis.up = False
        job = job_store.create_job("analyser", "run")

        self.redis.up = True
        job_store.update_job(job["id"], status="completed")
        self.assertNotIn(job["id"], job_store._memory)

        # The version served now is Redis's, not the stale in-memory one.
        self.redis.up = False
        self.assertEqual(job_store.list_jobs(), [])

    def test_a_completed_job_says_when_it_counted_errors(self):
        for label, status, errors in (("clean", "completed", 0), ("partial", "completed", 1), ("broken", "failed", 1)):
            job = job_store.create_job("bulk-summarise", label)
            job_store.update_job(job["id"], status=status, result={"errors": errors})
        app = Flask(__name__)
        app.register_blueprint(dashboard.bp)
        jobs = app.test_client().get("/pipeline/jobs").get_json()["jobs"]
        self.assertEqual({job["label"]: job["with_errors"] for job in jobs},
                         {"clean": False, "partial": True, "broken": False})


class ForgetFinished(unittest.TestCase):
    """The Remove buttons in the jobs panel drop entries, never work in flight."""

    def setUp(self):
        self.redis = FakeRedis()
        job_store._memory.clear()
        patcher = mock.patch.object(job_store, "_command", side_effect=self.redis)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.addCleanup(job_store._memory.clear)
        for status in ("completed", "failed", "running", "queued"):
            job = job_store.create_job("analyser", status)
            job_store.update_job(job["id"], status=status)

    def _statuses(self):
        return sorted(job["status"] for job in job_store.list_jobs())

    def test_removing_completed_keeps_the_rest(self):
        self.assertEqual(job_store.forget_finished(("completed",)), 1)
        self.assertEqual(self._statuses(), ["failed", "queued", "running"])

    def test_removing_all_keeps_queued_and_running(self):
        self.assertEqual(job_store.forget_finished(), 2)
        self.assertEqual(self._statuses(), ["queued", "running"])

    def _quiet_for(self, status, seconds):
        """Backdate a job's last write. Every save stamps updated_at, so the
        stored record is edited in place instead."""
        for job_id, raw in self.redis.hash.items():
            stored = json.loads(raw)
            if stored["status"] == status:
                stored["updated_at"] = time.time() - seconds
                self.redis.hash[job_id] = json.dumps(stored)

    def test_a_stalled_entry_without_a_worker_goes(self):
        """A run cut off by a restart had to stay quiet for four hours first,
        and All left it alone, so for an afternoon nothing removed it."""
        self._quiet_for("running", 40 * 60)
        self._quiet_for("queued", 5 * 60)

        self.assertEqual(job_store.forget_abandoned(), 1)
        self.assertEqual(self._statuses(), ["completed", "failed", "queued"])

    def test_a_quiet_job_this_process_is_still_working_on_stays(self):
        self._quiet_for("running", 5 * 3600)
        running = next(job for job in job_store.list_jobs() if job["status"] == "running")
        done = threading.Event()
        worker = threading.Thread(target=done.wait, name=job_store.thread_name(running["id"]))
        worker.start()
        self.addCleanup(worker.join)
        self.addCleanup(done.set)

        self.assertEqual(job_store.forget_abandoned(), 0)
        self.assertIn("running", self._statuses())

    def test_a_job_a_restart_left_running_does_not_block_the_next(self):
        """Publish and Resend got the dead job back and sent nothing, and a
        briefing could not be saved while its draft was still 'running'."""
        running = next(job for job in job_store.list_jobs() if job["status"] == "running")
        job_store.update_job(running["id"], entity="evt-1", action="notify")
        self.assertEqual(job_store.in_flight_for("evt-1", "notify")["id"], running["id"])
        self._quiet_for("running", 40 * 60)
        self.assertIsNone(job_store.in_flight_for("evt-1", "notify"))

    def test_all_in_the_panel_takes_the_abandoned_entries_too(self):
        self._quiet_for("running", 40 * 60)
        app = Flask(__name__)
        app.register_blueprint(dashboard.bp)
        with mock.patch.object(dashboard.audit, "record"):
            reply = app.test_client().post("/pipeline/jobs/clear", json={"scope": "all"})
        self.assertEqual(reply.get_json(), {"ok": True, "removed": 3})
        self.assertEqual(self._statuses(), ["queued"])


class InstallsOnOneRedis(unittest.TestCase):
    """Installs on one MISP use its Redis, and most have the default key. Under
    one key each showed and cleared the jobs of the others."""

    def setUp(self):
        self.hashes = {}
        patcher = mock.patch.object(job_store, "_command", side_effect=self.command)
        patcher.start()
        self.addCleanup(patcher.stop)

    def command(self, name, key, *args):
        jobs = self.hashes.setdefault(key, {})
        if name == "HSET":
            jobs[args[0]] = args[1]
            return 1
        if name == "HGETALL":
            return [part for item in jobs.items() for part in item]
        if name == "HDEL":
            return int(jobs.pop(args[0], None) is not None)
        return jobs.get(args[0]) if name == "HGET" else 1

    @contextlib.contextmanager
    def install(self, secret, key="zsazsa:jobs"):
        with mock.patch.object(config, "SECRET_KEY", secret, create=True), \
             mock.patch.object(config, "JOB_REDIS_KEY", key, create=True):
            yield

    def test_each_sees_and_clears_only_its_own_jobs(self):
        for key in ("zsazsa:jobs", "team:jobs"):
            with self.subTest(key=key):
                with self.install("first", key):
                    job = job_store.create_job("import", label="A TLP:RED title")
                    job_store.update_job(job["id"], status="completed")
                with self.install("second", key):
                    self.assertEqual(job_store.list_jobs(), [])
                    self.assertEqual(job_store.forget_finished(), 0)
                with self.install("first", key):
                    self.assertEqual([j["id"] for j in job_store.list_jobs()], [job["id"]])

    def test_the_name_starts_with_the_configured_key_and_does_not_hold_the_secret(self):
        with self.install("first", "team:jobs"):
            self.assertRegex(job_store._hash_key(), r"^team:jobs:[0-9a-f]{16}$")

    def test_the_web_app_and_the_scheduled_runs_agree_whatever_their_environment(self):
        with self.install("first"):
            here = job_store._hash_key()
            with mock.patch.dict(os.environ, SECRET_KEY="only the web app has this"):
                self.assertEqual(job_store._hash_key(), here)

    def test_the_secret_of_the_example_tells_no_installs_apart(self):
        example = (Path(__file__).resolve().parent.parent / "config" / "__init__.py.example").read_text()
        secret = re.search(r"^SECRET_KEY = '(.*)'", example, re.M)[1]
        for value in (secret, "", None):
            with self.subTest(value=value), self.install(value):
                self.assertEqual(job_store._hash_key(), "zsazsa:jobs")


if __name__ == "__main__":
    unittest.main()
