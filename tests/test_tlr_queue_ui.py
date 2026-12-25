"""Browser checks for the threat landscape queue: removing sources without
loading the page again.

The trash button of a source, or the one beside the count of selected sources,
takes the sources off the page at once, and the queue drawn again by the
server then replaces the queue card and the queue figure in the banner, so the
counts and the filters follow. The page itself stays: what is ticked stays
ticked, but a source on its way out is unticked, and select all leaves it
alone, so "Add to threat landscape" cannot post it. A removal MISP refuses puts
the source back with a warning. Once the last source is gone the queue card
goes and the figure says 0. Select all leaves a source a report holds unticked.

The queue and MISP are stubbed, so these need no MISP, but they drive a real
Chromium and are opt-in like the other browser checks:

    ZSAZSA_UI_TESTS=1 python -m unittest tests.test_tlr_queue_ui
"""

import os
import tempfile
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import config

UI_TESTS = os.environ.get("ZSAZSA_UI_TESTS") == "1"
CHROME = os.environ.get("ZSAZSA_UI_CHROME") or None

REPORT = SimpleNamespace(
    uuid="5f0c7a3e-1b2c-4d5e-8f90-a1b2c3d4e5f6", tlr_id="TLR-00007", title="Q3", review_state="draft",
    entries=[SimpleNamespace(event_uuid="e1", excluded=False)], reporting_period="2026 Q3", tlp="amber",
    author="", scope_sectors=[], scope_geography=[], purpose="", top_threats="", audience_level="",
    threat_sections=[])


def _event(uuid, source_id="scraper"):
    return {"uuid": uuid, "info": f"Event {uuid}", "date": "2026-09-01", "tags": [], "source_id": source_id,
            "in_reports": [REPORT] if uuid == "e1" else []}


@unittest.skipUnless(UI_TESTS, "set ZSAZSA_UI_TESTS=1 to run the browser checks")
class TheQueueInTheBrowser(unittest.TestCase):
    queue = []
    refused = set()
    # Set, it holds each removal until it is released.
    gate = None

    @classmethod
    def _queued(cls, tlrs, limit=None):
        return [dict(ev) for ev in cls.queue]

    @classmethod
    def _remove(cls, ev):
        if cls.gate is not None:
            cls.gate.wait(10)
        if ev["uuid"] in cls.refused:
            raise RuntimeError("MISP refused")
        cls.queue[:] = [e for e in cls.queue if e["uuid"] != ev["uuid"]]
        return ""

    @classmethod
    def setUpClass(cls):
        from playwright.sync_api import sync_playwright
        from werkzeug.serving import make_server

        from webapp import collection_cache, create_app, misp_store
        from webapp.routes import threat_landscape

        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        for patcher in (mock.patch.object(config, "DB_FILE", str(Path(tmp.name) / "test.db"), create=True),
                        mock.patch.object(config, "LOG_FILE", str(Path(tmp.name) / "test.log"), create=True),
                        mock.patch.object(config, "MISP_SESSION_REDIRECT_TO_LOGIN", False),
                        mock.patch.object(config, "MISP_SESSION_COOKIE_NAME", "MISP-test", create=True),
                        mock.patch.object(collection_cache, "start_worker"),
                        mock.patch.object(misp_store, "list_tlrs", return_value=[REPORT]),
                        # The page header asks for the MISP status.
                        mock.patch.object(misp_store, "test_webapp_misp", return_value={"ok": True}),
                        mock.patch.object(misp_store, "list_collection_sources", return_value=[]),
                        mock.patch.object(threat_landscape, "_queued_events", side_effect=cls._queued),
                        mock.patch.object(threat_landscape, "_remove_queued_event", side_effect=cls._remove),
                        mock.patch.object(threat_landscape.audit, "record")):
            patcher.start()
            cls.addClassCleanup(patcher.stop)

        cls._server = make_server("127.0.0.1", 0, create_app(), threaded=True)
        cls.base_url = f"http://127.0.0.1:{cls._server.server_port}"
        thread = threading.Thread(target=cls._server.serve_forever, daemon=True)
        thread.start()
        cls.addClassCleanup(thread.join)
        cls.addClassCleanup(cls._server.shutdown)

        cls._playwright = sync_playwright().start()
        cls.addClassCleanup(cls._playwright.stop)
        cls.browser = cls._playwright.chromium.launch(executable_path=CHROME)
        cls.addClassCleanup(cls.browser.close)

    def setUp(self):
        type(self).queue = [_event("e1"), _event("e2"), _event("e3"), _event("e4", source_id="manual-isac")]
        type(self).refused = set()
        type(self).gate = None
        self.errors = []
        self.page = self.browser.new_page(viewport={"width": 1440, "height": 900})
        self.page.on("pageerror", lambda e: self.errors.append(str(e)))
        self.page.on("dialog", lambda dialog: dialog.accept())
        response = self.page.goto(self.base_url + "/products/threat-landscape/", wait_until="load")
        self.assertEqual(response.status, 200)
        # Gone after a reload, so it tells the page stayed.
        self.page.evaluate("window.stayed = true")

    def tearDown(self):
        self.assertEqual(self.errors, [], "the page raised JavaScript errors")
        self.page.close()

    def rows(self):
        return self.page.eval_on_selector_all(
            "#tlr-build-form .tlr-pick", "boxes => boxes.filter(b => !b.closest('tr').hidden).map(b => b.value)")

    def kpi(self):
        return self.page.text_content("#tlr-queue-kpi b").strip()

    def trash(self, uuid):
        self.page.click(f'button[form="tlr-remove-one"][value="{uuid}"]')

    def settled(self, count):
        """Wait until the server's queue is in, with this many sources."""
        self.page.wait_for_function("n => document.querySelector('#tlr-queue-kpi b').textContent.trim() === String(n)",
                                    arg=count)
        self.page.wait_for_timeout(100)

    def test_a_trash_button_removes_its_source_and_the_counts_and_filters_follow(self):
        self.assertEqual(self.kpi(), "4")
        self.trash("e4")
        self.settled(3)
        self.assertTrue(self.page.evaluate("window.stayed === true"), "the page was not loaded again")
        self.assertEqual(self.rows(), ["e1", "e2", "e3"])
        self.assertEqual(self.page.text_content("#queue .card-header .badge").strip(), "3")
        sources = self.page.eval_on_selector_all("select[name=source] option", "os => os.map(o => o.value)")
        self.assertEqual(sources, ["", "scraper"], "the collection source of the removed source is no longer offered")

    def test_the_selected_sources_go_together_and_other_ticks_stay(self):
        self.page.check('.tlr-pick[value="e2"]')
        self.page.check('.tlr-pick[value="e3"]')
        self.assertTrue(self.page.is_visible("#tlr-remove-selected"))
        self.assertEqual(self.page.text_content("#tlr-selected-count"), "2")
        self.page.click("#tlr-remove-btn")
        self.settled(2)
        self.assertEqual(self.rows(), ["e1", "e4"])
        self.assertFalse(self.page.is_visible("#tlr-remove-selected"))

        self.page.check('.tlr-pick[value="e4"]')
        self.trash("e1")
        self.settled(1)
        self.assertEqual(self.rows(), ["e4"])
        self.assertTrue(self.page.is_checked('.tlr-pick[value="e4"]'), "a tick survives the queue drawn again")
        self.assertEqual(self.page.text_content("#tlr-selected-count"), "1")
        self.assertEqual(self.page.text_content("#tlr-pick-count"), "1")

    def test_a_source_on_its_way_out_is_not_ticked_or_added(self):
        type(self).gate = gate = threading.Event()
        self.addCleanup(gate.set)
        self.page.check('.tlr-pick[value="e2"]')
        self.page.check('.tlr-pick[value="e3"]')
        self.trash("e2")
        self.page.check("#tlr-select-all")
        ticked = self.page.eval_on_selector_all("#tlr-build-form .tlr-pick:checked", "boxes => boxes.map(b => b.value)")
        self.assertEqual(ticked, ["e3", "e4"], "the build would otherwise post it")
        self.assertEqual(self.page.text_content("#tlr-pick-count"), "2")
        gate.set()
        self.settled(3)
        self.assertEqual(self.rows(), ["e1", "e3", "e4"])

    def test_a_refused_removal_puts_the_source_back_with_a_warning(self):
        type(self).refused = {"e2"}
        self.trash("e2")
        self.page.wait_for_selector("#flash-container .alert-warning")
        self.page.wait_for_timeout(100)
        self.assertEqual(self.rows(), ["e1", "e2", "e3", "e4"])
        self.assertEqual(self.kpi(), "4")
        self.assertIn("could not be removed", self.page.text_content("#flash-container"))

    def test_the_last_source_takes_the_queue_card_with_it(self):
        type(self).queue = [_event("e2")]
        self.page.reload(wait_until="load")
        self.trash("e2")
        self.settled(0)
        self.assertIsNone(self.page.query_selector("#queue"))
        self.assertEqual(self.page.get_attribute("#tlr-queue-kpi", "href"), None, "no card left to point at")

    def test_select_all_leaves_a_source_a_report_holds_unticked(self):
        self.assertIn("In TLR-00007", self.page.text_content('tr.queue-held'))
        self.page.check("#tlr-select-all")
        ticked = self.page.eval_on_selector_all(".tlr-pick:checked", "boxes => boxes.map(b => b.value)")
        self.assertEqual(ticked, ["e2", "e3", "e4"])


if __name__ == "__main__":
    unittest.main()
