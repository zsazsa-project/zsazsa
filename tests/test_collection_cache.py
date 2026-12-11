"""Tests for the collection cache query behaviour.

Pins the C-1 fix: a selective tag filter must not silently drop matching events
that happen to be older than the result cap. Also pins the counts two filters
on the collection page read, of the attributes with to_ids and of the
indicators in an event's article, and that a cache from before those counts
upgrades in place. Uses a throwaway SQLite file.

    python -m unittest tests.test_collection_cache
"""

import os
import sqlite3
import tempfile
import time
import unittest
from types import SimpleNamespace
from unittest import mock

from pymisp import MISPEvent, MISPObject, PyMISP

from webapp import collection_cache


def _row(uuid, date, tags, source_id="src"):
    return {
        "source_id": source_id,
        "uuid": uuid,
        "event_id": uuid,
        "info": f"event {uuid}",
        "date": date,
        "tags": tags,
        "galaxy_names": [],
    }


class GetEvents(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        self._tmp.close()
        self._orig_db = collection_cache._DB_FILE
        collection_cache._DB_FILE = self._tmp.name
        collection_cache.init_db()

    def tearDown(self):
        collection_cache._DB_FILE = self._orig_db
        os.unlink(self._tmp.name)

    def test_filter_finds_old_matching_event_beyond_the_cap(self):
        # 20 recent events without the tag, plus one tagged event that is the
        # oldest of all. With the old `limit * 3` pre-cap and a small limit the
        # tagged event would be sliced off before filtering.
        for i in range(20):
            collection_cache.insert_event(_row(f"new-{i:02d}", f"2024-02-{i + 1:02d}", ["other"]))
        collection_cache.insert_event(_row("old-tagged", "2023-01-01", ["zsazsa:queue"]))

        matches = collection_cache.get_events(["src"], ["zsazsa:queue"], limit=5)
        self.assertEqual([m["uuid"] for m in matches], ["old-tagged"])

    def test_unfiltered_respects_limit_and_date_order(self):
        for i in range(10):
            collection_cache.insert_event(_row(f"e-{i:02d}", f"2024-03-{i + 1:02d}", ["x"]))
        events = collection_cache.get_events(["src"], [], limit=3)
        self.assertEqual(len(events), 3)
        # Newest first.
        self.assertEqual([e["uuid"] for e in events], ["e-09", "e-08", "e-07"])

    def test_without_a_limit_every_event_is_returned_newest_first(self):
        for i in range(10):
            collection_cache.insert_event(_row(f"e-{i:02d}", f"2024-03-{i + 1:02d}", ["x"]))
        events = collection_cache.get_events(["src"], [], limit=None)
        self.assertEqual([e["uuid"] for e in events], [f"e-{i:02d}" for i in range(9, -1, -1)])

    def test_requires_all_tag_filters(self):
        collection_cache.insert_event(_row("both", "2024-01-02", ["a", "b"]))
        collection_cache.insert_event(_row("only-a", "2024-01-01", ["a"]))
        matches = collection_cache.get_events(["src"], ["a", "b"], limit=10)
        self.assertEqual([m["uuid"] for m in matches], ["both"])

    def test_excluded_events_do_not_take_a_place_under_the_limit(self):
        """The threat landscape queue leaves out events a report holds; counted
        first and dropped after, they pushed waiting events out of the result."""
        for i in range(5):
            collection_cache.insert_event(_row(f"e-{i}", f"2024-04-0{i + 1}", ["q"]))
        for tags in (["q"], []):
            with self.subTest(tags=tags):
                events = collection_cache.get_events(["src"], tags, limit=2, exclude={"e-4", "e-3"})
                self.assertEqual([e["uuid"] for e in events], ["e-2", "e-1"])

    def test_no_source_ids_returns_empty(self):
        self.assertEqual(collection_cache.get_events([], ["a"], limit=5), [])

    def test_init_db_is_idempotent(self):
        # W-5: re-running migrations must swallow only "duplicate column" errors,
        # so a second init on an already-migrated DB does not raise.
        collection_cache.init_db()
        collection_cache.init_db()

    def test_source_status_event_count_is_live_not_persisted(self):
        # N-3: source_status no longer stores event_count; get_source_status must
        # report the actual current row count for the source.
        for i in range(3):
            collection_cache.insert_event(_row(f"s-{i}", f"2024-04-0{i + 1}", ["x"]))
        with collection_cache._db() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO source_status (source_id, last_fetch, error) VALUES (?, ?, ?)",
                ("src", 123.0, None),
            )
        status = collection_cache.get_source_status()
        self.assertEqual(status["src"]["event_count"], 3)

    def test_a_refresh_keeps_events_cached_while_it_ran(self):
        # A manual entry is written to the cache by the request that creates it.
        # When a refresh for that source is already in flight, its search ran
        # before the event existed, so the replace must not take the row with it.
        collection_cache.insert_event(_row("stale", "2024-01-01", [], source_id="manual-x"))
        time.sleep(0.01)

        def search(**kwargs):
            collection_cache.insert_event(_row("entered-meanwhile", "2024-06-01", [], source_id="manual-x"))
            return []

        misp = mock.create_autospec(PyMISP, instance=True)
        misp.search.side_effect = search
        src = {"id": "manual-x", "kind": "manual", "url": "u", "api_key": "k", "source_tag": 'zsazsa:source="x"'}
        with mock.patch.object(collection_cache, "PyMISP", return_value=misp):
            collection_cache.refresh_source(src)
        self.assertIsNone(collection_cache.get_source_status()["manual-x"]["error"])

        cached = [e["uuid"] for e in collection_cache.get_events(["manual-x"], [], limit=10)]
        self.assertEqual(cached, ["entered-meanwhile"])

    def test_source_status_reports_last_run_counts(self):
        # The pipeline page reads these to show what the last import fetched,
        # which is separate from how many rows are currently cached.
        collection_cache.insert_event(_row("s-0", "2024-05-01", ["x"]))
        with collection_cache._db() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO source_status"
                " (source_id, last_fetch, error, last_duration_s, last_event_count, last_new_count)"
                " VALUES (?, ?, ?, ?, ?, ?)",
                ("src", 123.0, None, 4.2, 87, 3),
            )
        st = collection_cache.get_source_status()["src"]
        self.assertEqual((st["last_event_count"], st["last_new_count"], st["last_duration_s"]),
                         (87, 3, 4.2))
        self.assertEqual(st["event_count"], 1)


def _attribute(value, type="vulnerability"):
    return SimpleNamespace(type=type, value=value)


class EventCves(unittest.TestCase):
    """The CVEs on an event decide whether the analyser writes a vulnerability
    advisory for it, and they are what the collection page shows against the
    row. Both read them from here, so they cannot disagree about an event."""

    def cves(self, attributes=(), objects=(), info=""):
        return collection_cache.event_cves(
            SimpleNamespace(attributes=list(attributes), objects=list(objects), info=info))

    def test_vulnerability_attributes_are_read_and_normalised(self):
        self.assertEqual(self.cves([_attribute(" cve-2026-1234 ")]), ["CVE-2026-1234"])

    def test_other_attribute_types_are_left_alone(self):
        self.assertEqual(self.cves([_attribute("evil.example", type="domain")]), [])

    def test_a_cve_on_an_object_counts(self):
        obj = SimpleNamespace(attributes=[_attribute("CVE-2026-4444")])
        self.assertEqual(self.cves(objects=[obj]), ["CVE-2026-4444"])

    def test_the_same_cve_twice_is_reported_once(self):
        self.assertEqual(
            self.cves([_attribute("CVE-2026-1234"), _attribute("cve-2026-1234")]),
            ["CVE-2026-1234"])

    def test_the_title_is_read_only_when_no_attribute_names_one(self):
        """A scraped article often names its CVE in the title and nowhere else."""
        self.assertEqual(self.cves(info="Patch now: CVE-2026-9999 exploited"), ["CVE-2026-9999"])
        self.assertEqual(
            self.cves([_attribute("CVE-2026-1234")], info="About CVE-2026-9999"),
            ["CVE-2026-1234"])

    def test_an_event_with_nothing_to_go_on_has_no_cves(self):
        self.assertEqual(self.cves(info="A phishing campaign"), [])


def _ids_attribute(to_ids, deleted=False):
    return SimpleNamespace(to_ids=to_ids, deleted=deleted)


class IdsAttributeCount(unittest.TestCase):
    """MISP gives an event's attribute_count but not how many of them have
    to_ids, so the cache counts those itself when it stores the event."""

    def count(self, attributes=(), objects=()):
        return collection_cache.ids_attribute_count(
            SimpleNamespace(attributes=list(attributes), objects=list(objects)))

    def test_only_attributes_with_to_ids_count(self):
        self.assertEqual(self.count([_ids_attribute(True), _ids_attribute(False), _ids_attribute(True)]), 2)

    def test_the_attributes_of_objects_count(self):
        obj = SimpleNamespace(attributes=[_ids_attribute(True), _ids_attribute(False)])
        self.assertEqual(self.count([_ids_attribute(True)], [obj]), 2)

    def test_a_deleted_attribute_does_not_count(self):
        self.assertEqual(self.count([_ids_attribute(True, deleted=True)]), 0)

    def test_an_event_without_attributes_has_none(self):
        self.assertEqual(collection_cache.ids_attribute_count(SimpleNamespace()), 0)


class CountsInTheCache(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        self._tmp.close()
        self._orig_db = collection_cache._DB_FILE
        collection_cache._DB_FILE = self._tmp.name

    def tearDown(self):
        collection_cache._DB_FILE = self._orig_db
        os.unlink(self._tmp.name)

    def test_a_stored_event_keeps_both_attribute_counts(self):
        """Read from a PyMISP event as the refresh gets it, an object included."""
        collection_cache.init_db()
        event = MISPEvent()
        event.uuid, event.id, event.info, event.date = "e-1", 1, "From MISP", "2026-12-01"
        event.attribute_count = 4
        event.add_attribute("ip-dst", "198.51.100.7", to_ids=True)
        event.add_attribute("text", "a note", to_ids=False)
        person = MISPObject("person")
        person.add_attribute("e-mail", value="actor@example.org", to_ids=True)
        person.add_attribute("full-name", value="An Actor", to_ids=False)
        event.add_object(person)
        collection_cache.insert_event(collection_cache._extract_row(event, "src"))
        for read in (collection_cache.get_events(["src"], [], None), collection_cache.get_events_by_uuids(["e-1"])):
            with self.subTest(read=read):
                self.assertEqual((read[0]["attribute_count"], read[0]["ids_attribute_count"]), (4, 2))

    def test_a_cache_from_before_the_count_upgrades_in_place(self):
        """The column is added to an existing table, and the rows already in it
        have no count until their source is refreshed."""
        with sqlite3.connect(self._tmp.name) as conn:
            conn.execute("""CREATE TABLE events (
                source_id TEXT NOT NULL, uuid TEXT NOT NULL, event_id TEXT, info TEXT, date TEXT,
                tags TEXT, org TEXT, orgc TEXT, attribute_count INTEGER DEFAULT 0,
                object_count INTEGER DEFAULT 0, galaxy_names TEXT, report_count INTEGER DEFAULT 0,
                has_ai_summary INTEGER DEFAULT 0, fetched_at REAL, PRIMARY KEY (source_id, uuid))""")
            conn.execute("INSERT INTO events (source_id, uuid, date, tags, attribute_count)"
                         " VALUES ('src', 'old', '2026-01-01', '[]', 4)")
        conn.close()
        collection_cache.init_db()
        [old] = collection_cache.get_events(["src"], [], None)
        self.assertEqual((old["attribute_count"], old["ids_attribute_count"], old["report_indicator_count"]),
                         (4, None, None))

    def test_a_stored_event_keeps_the_indicators_of_its_article(self):
        collection_cache.init_db()
        article = SimpleNamespace(name="Article", content="C2 at 45.115.26[.]23 and ns[.]mo7sen[.]dev.")
        event = SimpleNamespace(uuid="e-2", id=2, info="An article", date="2026-12-01", event_reports=[article])
        collection_cache.insert_event(collection_cache._extract_row(event, "src"))
        self.assertEqual(collection_cache.get_events(["src"], [], None)[0]["report_indicator_count"], 2)
        self.assertEqual(collection_cache.get_events_by_uuids(["e-2"])[0]["report_indicator_count"], 2)


def _report(content, name="Article", deleted=False):
    return SimpleNamespace(name=name, content=content, deleted=deleted)


class ReportIndicatorCount(unittest.TestCase):
    """Only the article is read: not what zsazsa wrote itself, which repeats
    the article's indicators, and not a deleted report."""

    def test_the_article_is_counted(self):
        self.assertEqual(collection_cache.report_indicator_count([_report("From 185.99.255[.]28.")]), 1)

    def test_an_ai_summary_or_a_lookup_is_not_the_article(self):
        own = [_report("From 185.99.255[.]28.", name=collection_cache.AI_SUMMARY_PREFIX + " Summary"),
               _report("From 185.99.255[.]28.", name=collection_cache.LOOKUP_REPORT_PREFIX + " Lookup")]
        self.assertEqual(collection_cache.report_indicator_count(own), 0)

    def test_a_deleted_report_is_not_read(self):
        self.assertEqual(collection_cache.report_indicator_count([_report("From 185.99.255[.]28.", deleted=True)]), 0)

    def test_an_event_without_reports_has_none(self):
        self.assertEqual(collection_cache.report_indicator_count([]), 0)


if __name__ == "__main__":
    unittest.main()
