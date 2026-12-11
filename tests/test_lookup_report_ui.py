"""Browser checks for adding an indicator lookup to an event as a report.

The report shows straight away where the lookup was made: under the reports of
the event page and of a manual entry, and last in the preview on Data
collection, where the row counts it too. Until now it showed only after a
reload or a cache refresh.

MISP is stubbed, so these need no MISP, but they drive a real Chromium and
are opt-in like the other browser checks:

    ZSAZSA_UI_TESTS=1 python -m unittest tests.test_lookup_report_ui
"""

import os
import tempfile
import threading
import unittest
from pathlib import Path

UI_TESTS = os.environ.get("ZSAZSA_UI_TESTS") == "1"
CHROME = os.environ.get("ZSAZSA_UI_CHROME") or None

UUID = "3947bfb3-0115-45a2-b757-ad66a7d9f629"
SOURCE = {"id": "community-misp", "kind": "misp", "label": "Community MISP", "url": "https://community.example",
          "allow_reports": True}
ROW = {"event_id": "342392", "event_uuid": "6cb94c67-172c-436e-bf15-8bf6bee32566",
       "event_url": "https://community.example/events/view/342392", "event_title": "CTM360 Collection",
       "creator_org": "CTM360_6493", "value": "45.227.254.43", "event_date": "2026-07-15", "tags": ["tlp:clear"],
       "tlp": "clear", "tlp_tagged": True, "attribute_timestamp": "2026-11-22 08:54", "type": "ip-dst",
       "server_label": "Community MISP", "server_id": "community-misp", "_ts": 1, "attribute_id": "1",
       "to_ids": True}
ADDED = "[zsazsa-lookup] 45.227.254.43 on Community MISP"


@unittest.skipUnless(UI_TESTS, "set ZSAZSA_UI_TESTS=1 to run the browser checks")
class AddedReportInTheBrowser(unittest.TestCase):
    reports = []

    @classmethod
    def _add_report(cls, event_id, report):
        cls.reports.append({"name": report.name, "content": report.content, "date": "2026-12-04", "tags": []})
        return {}

    @classmethod
    def setUpClass(cls):
        from unittest import mock

        from playwright.sync_api import sync_playwright
        from pymisp import MISPEvent, PyMISP
        from werkzeug.serving import make_server

        import config
        from webapp import collection_cache, create_app, misp_store
        from webapp.routes import data_collection

        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.event = MISPEvent()
        cls.event.uuid, cls.event.id, cls.event.info, cls.event.date = UUID, 334426, "INC and The Gentlemen", "2026-10-21"
        misp = mock.create_autospec(PyMISP, instance=True)
        misp.get_event.return_value = cls.event
        misp.add_event_report.side_effect = cls._add_report
        misp.publish.return_value = {}
        manual = {"uuid": UUID, "info": "Manual entry", "date": "2026-10-21", "tags": [], "attributes": [],
                  "reports": cls.reports, "distribution": 0}
        patchers = [mock.patch.object(config, "DB_FILE", str(Path(tmp.name) / "test.db"), create=True),
                    mock.patch.object(config, "LOG_FILE", str(Path(tmp.name) / "test.log"), create=True),
                    mock.patch.object(config, "MISP_SESSION_REDIRECT_TO_LOGIN", False),
                    mock.patch.object(config, "MISP_SESSION_COOKIE_NAME", "MISP-test", create=True),
                    mock.patch.object(collection_cache, "_DB_FILE", str(Path(tmp.name) / "cache.db")),
                    mock.patch.object(collection_cache, "start_worker"),
                    mock.patch.object(data_collection.audit, "record"),
                    mock.patch.object(misp_store, "lookup_servers", return_value=[
                        {"id": "community-misp", "label": "Community MISP", "url": "https://community.example"}]),
                    mock.patch.object(misp_store, "lookup_indicator", return_value=([ROW], False, [])),
                    mock.patch.object(misp_store, "get_manual_collection_event", return_value=manual),
                    mock.patch.object(data_collection, "_sources", return_value=[SOURCE]),
                    mock.patch.object(data_collection, "_find_source", return_value=SOURCE),
                    mock.patch.object(data_collection, "_connect_source", return_value=(misp, None)),
                    mock.patch.object(data_collection, "_event_with_reports",
                                      side_effect=lambda src, uuid: (cls.event, list(cls.reports), None)),
                    mock.patch.object(data_collection, "_draft_briefings", return_value=[]),
                    mock.patch.object(data_collection, "_extraction", return_value={"job": "", "has_article": True})]
        for patcher in patchers:
            patcher.start()
            cls.addClassCleanup(patcher.stop)
        collection_cache.init_db()
        collection_cache.insert_event(collection_cache._extract_row(cls.event, SOURCE["id"]))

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
        self.reports[:] = [{"name": "Article", "content": "The loader called 45.227.254[.]43.", "date": "", "tags": []}]
        self.errors = []
        self.page = self.browser.new_page(viewport={"width": 1440, "height": 900})
        self.page.on("pageerror", lambda e: self.errors.append(str(e)))

    def tearDown(self):
        self.page.close()
        self.assertEqual(self.errors, [], "the page raised JavaScript errors")

    def add_lookup(self):
        """Look the indicator in the article up and add the answer as a report."""
        self.page.locator(".report-md-body .ioc").first.click()
        self.page.get_by_role("button", name="Look up", exact=True).click()
        self.page.get_by_role("button", name="Add to this event as a report").click()
        self.page.get_by_text("Added to this event as the report").wait_for()

    def test_the_event_page_shows_it_under_the_article(self):
        self.page.goto(f"{self.base_url}/collection/{UUID}?source=community-misp")
        self.add_lookup()
        reports = self.page.locator("#event-reports")
        self.assertEqual(reports.locator(".report-name").all_inner_texts(), [ADDED])
        self.assertIn("Lookup of 45.227.254.43", reports.locator(".report-md-body").last.inner_text())

    def test_the_manual_entry_shows_it_under_the_article(self):
        self.page.goto(f"{self.base_url}/collection/manual/{UUID}")
        self.add_lookup()
        self.assertEqual(self.page.locator("#event-reports .report-name").all_inner_texts(), [ADDED])

    def test_the_preview_lists_it_and_the_row_counts_it(self):
        self.page.goto(f"{self.base_url}/collection/")
        row = self.page.locator(f'tr[data-uuid="{UUID}"]')
        row.locator(".event-preview-link").first.click()
        reports = self.page.locator("#preview-reports-acc")
        reports.locator(".ioc").first.wait_for()
        self.add_lookup()
        self.assertEqual(reports.locator(".accordion-button").all_inner_texts()[-1].split("\n")[0], ADDED)
        self.assertEqual(self.page.locator("#preview-reports-count").inner_text(), "2")
        added = reports.locator(".accordion-item").last
        added.locator(".accordion-button").click()
        added.locator(".accordion-collapse.show").wait_for()
        self.page.wait_for_function(
            f"document.querySelector('tr[data-uuid=\"{UUID}\"] .report-count-cell').textContent.trim() === '2'")


if __name__ == "__main__":
    unittest.main()
