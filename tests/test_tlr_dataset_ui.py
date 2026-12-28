"""The trash buttons of a threat landscape report's dataset page, in a browser.

The ticked sources are in the triage form, so Remove posts them through a form
of its own; a row's own trash button posts that row alone, also after a
removal of the ticked ones was cancelled. They need Playwright and Chromium
and are opt-in like the other browser checks:

    ZSAZSA_UI_TESTS=1 python -m unittest tests.test_tlr_dataset_ui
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
UUID = "5f0c7a3e-1b2c-4d5e-8f90-a1b2c3d4e5f6"


def _report():
    from webapp import misp_store

    entries = []
    for n in (1, 2, 3):
        obj = misp_store._tlr_entry_obj({"event_uuid": f"e{n}", "event_info": f"Source {n}", "event_date": "2026-09-01",
                                         "source_id": "scraper", "tlp": "amber"})
        obj.uuid = f"obj-e{n}"
        entries.append(obj)
    report = misp_store._tlr_obj({"tlr_id": "TLR-00007", "title": "Q3", "reporting_period": "2026 Q3"})
    return misp_store._tlr_ns(SimpleNamespace(uuid=UUID, objects=[report, *entries], published=False, date=None))


@unittest.skipUnless(UI_TESTS, "set ZSAZSA_UI_TESTS=1 to run the browser checks")
class TheDatasetInTheBrowser(unittest.TestCase):
    removed = []

    @classmethod
    def _remove(cls, uuid, entry_uuids):
        cls.removed.append(sorted(entry_uuids))
        return len(entry_uuids)

    @classmethod
    def setUpClass(cls):
        from playwright.sync_api import sync_playwright
        from werkzeug.serving import make_server

        from webapp import collection_cache, create_app, misp_store
        from webapp.routes import threat_landscape

        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        report = _report()
        for patcher in (mock.patch.object(config, "DB_FILE", str(Path(tmp.name) / "test.db"), create=True),
                        mock.patch.object(config, "LOG_FILE", str(Path(tmp.name) / "test.log"), create=True),
                        mock.patch.object(config, "MISP_SESSION_REDIRECT_TO_LOGIN", False),
                        mock.patch.object(config, "MISP_SESSION_COOKIE_NAME", "MISP-test", create=True),
                        mock.patch.object(collection_cache, "start_worker"),
                        mock.patch.object(collection_cache, "_DB_FILE", str(Path(tmp.name) / "cache.db")),
                        mock.patch.object(misp_store, "get_tlr", return_value=report),
                        mock.patch.object(misp_store, "list_tlrs", return_value=[report]),
                        # The page header asks for the MISP status.
                        mock.patch.object(misp_store, "test_webapp_misp", return_value={"ok": True}),
                        mock.patch.object(misp_store, "list_collection_sources", return_value=[]),
                        mock.patch.object(misp_store, "list_pirs", return_value=[]),
                        mock.patch.object(misp_store, "galaxy_sectors", return_value=[]),
                        mock.patch.object(misp_store, "galaxy_geography", return_value=[]),
                        mock.patch.object(misp_store, "galaxy_threat_actors", return_value=[]),
                        mock.patch.object(misp_store, "galaxy_mitre_attack_patterns", return_value=[]),
                        mock.patch.object(misp_store, "remove_tlr_entries", side_effect=cls._remove),
                        mock.patch.object(threat_landscape.audit, "record")):
            patcher.start()
            cls.addClassCleanup(patcher.stop)
        collection_cache.init_db()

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
        type(self).removed = []
        self.errors = []
        self.answer = True
        self.page = self.browser.new_page(viewport={"width": 1440, "height": 900})
        self.page.on("pageerror", lambda e: self.errors.append(str(e)))
        self.page.on("dialog", lambda dialog: dialog.accept() if self.answer else dialog.dismiss())
        response = self.page.goto(f"{self.base_url}/products/threat-landscape/{UUID}/entries", wait_until="load")
        self.assertEqual(response.status, 200)

    def tearDown(self):
        self.assertEqual(self.errors, [], "the page raised JavaScript errors")
        self.page.close()

    def removal(self, click):
        with self.page.expect_navigation():
            click()
        self.page.wait_for_load_state("load")

    def test_remove_posts_the_ticked_sources(self):
        self.page.check('tr[data-entry-row="obj-e1"] .entry-pick')
        self.page.check('tr[data-entry-row="obj-e3"] .entry-pick')
        self.removal(lambda: self.page.click("#bulk-remove"))
        self.assertEqual(self.removed, [["obj-e1", "obj-e3"]])

    def test_a_trash_button_posts_its_row_alone_after_a_cancelled_removal(self):
        self.page.check('tr[data-entry-row="obj-e1"] .entry-pick')
        self.page.check('tr[data-entry-row="obj-e2"] .entry-pick')
        self.answer = False
        self.page.click("#bulk-remove")
        self.page.wait_for_timeout(200)
        self.assertEqual(self.removed, [], "a cancelled removal posts nothing")
        self.answer = True
        self.removal(lambda: self.page.click('tr[data-entry-row="obj-e3"] .dataset-remove'))
        self.assertEqual(self.removed, [["obj-e3"]])


if __name__ == "__main__":
    unittest.main()
