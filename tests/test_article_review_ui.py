"""Browser checks for the review of an extracted event.

The Capability items have a checkbox per type that sets to_ids for that type
and no other. Putting a left out value back greys its line at once and works
in the background, one request at a time: what the analyst changes meanwhile
stays on the page, and a value MISP refuses gets its button back.

A value is marked in the article where it stands on its own, not inside a longer
word.

The diamond behind the four vertices stays inside its card, however many values
a vertex has.

The save is stubbed, so these need no MISP, but they drive a real Chromium
and are opt-in like the other browser checks:

    ZSAZSA_UI_TESTS=1 python -m unittest tests.test_article_review_ui
"""

import copy
import os
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

UI_TESTS = os.environ.get("ZSAZSA_UI_TESTS") == "1"
CHROME = os.environ.get("ZSAZSA_UI_CHROME") or None


def _capability(n, kind, value):
    return {"id": f"i{n}", "vertex": "capability", "kind": kind, "value": value, "candidate": None, "role": "",
            "assertion": "reported", "activity": "a1", "block": 1, "aliases": [],
            "map": {"as": "object", "template": "file", "fields": [], "label": f"{kind} object"},
            "ticked": True, "to_ids": False}


def _left(n):
    return {"id": f"l{n}", "vertex": "infrastructure", "kind": "domain", "value": f"left{n}.example", "candidate": None,
            "role": "", "assertion": "reported", "activity": "a1", "block": 1, "aliases": [], "why": "not placed"}


@unittest.skipUnless(UI_TESTS, "set ZSAZSA_UI_TESTS=1 to run the browser checks")
class TheReviewInTheBrowser(unittest.TestCase):
    @classmethod
    def _save(cls, uuid, data, user):
        """What save_review does to the review, once the test lets it go on."""
        from core import article_extract
        from webapp.article_events import ExtractionError

        cls.sent.append(data)
        if not cls.go_on.wait(20):
            raise AssertionError("the test never let the save go on")
        if cls.refuse:
            raise ExtractionError("MISP is away")
        for left_id in data.get("put_back") or []:
            article_extract.put_back(cls.state["extraction"], left_id, {})
        by_id = {i["id"]: i for i in cls.state["extraction"]["items"]}
        for change in data.get("items") or []:
            by_id[change["id"]].update(ticked=change["ticked"], to_ids=change["to_ids"])
        return cls._view()

    @classmethod
    def _view(cls, *_):
        return {"uuid": cls.draft_uuid, "title": "ROMULUS", "state": "review", "pushes": [], **copy.deepcopy(cls.state)}

    @classmethod
    def setUpClass(cls):
        from playwright.sync_api import sync_playwright
        from werkzeug.serving import make_server

        import config
        from tests.test_article_events import DRAFT, draft
        from webapp import article_events, audit, collection_cache, create_app, job_store, misp_session

        cls.draft_uuid = DRAFT
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        for patcher in (mock.patch.object(config, "DB_FILE", str(Path(tmp.name) / "test.db"), create=True),
                        mock.patch.object(config, "LOG_FILE", str(Path(tmp.name) / "test.log"), create=True),
                        mock.patch.object(config, "MISP_SESSION_REDIRECT_TO_LOGIN", False),
                        mock.patch.object(config, "MISP_SESSION_COOKIE_NAME", "MISP-test", create=True),
                        mock.patch.object(collection_cache, "start_worker"),
                        mock.patch.object(job_store, "_command", return_value=None),
                        mock.patch.object(audit, "record"),
                        mock.patch.object(misp_session, "current_user_can_publish", return_value=True),
                        mock.patch.object(article_events, "get_draft", side_effect=lambda uuid: draft()),
                        mock.patch.object(article_events, "load_state", side_effect=lambda event: cls.state),
                        mock.patch.object(article_events, "review_view", side_effect=cls._view),
                        mock.patch.object(article_events, "save_review", side_effect=cls._save),
                        mock.patch.object(article_events, "public_targets", return_value=[]),
                        mock.patch.object(article_events, "push_history", return_value=[])):
            patcher.start()
            cls.addClassCleanup(patcher.stop)

        cls._server = make_server("127.0.0.1", 0, create_app(), threaded=True)
        thread = threading.Thread(target=cls._server.serve_forever, daemon=True)
        thread.start()
        cls.addClassCleanup(thread.join)
        cls.addClassCleanup(cls._server.shutdown)
        cls.url = f"http://127.0.0.1:{cls._server.server_port}/collection/extract/{DRAFT}"

        cls._playwright = sync_playwright().start()
        cls.addClassCleanup(cls._playwright.stop)
        cls.browser = cls._playwright.chromium.launch(executable_path=CHROME)
        cls.addClassCleanup(cls.browser.close)

    def setUp(self):
        from tests.test_article_events import state

        cls = type(self)
        cls.state, cls.sent, cls.go_on, cls.refuse = state(), [], threading.Event(), False
        cls.state["blocks"] = [{"id": 1, "kind": "p", "text": "The article.", "furniture": False}]
        cls.state["extraction"]["items"][0].update(candidate=None, block=1, to_ids=True)
        cls.state["extraction"]["items"] += [_capability(2, "malware", "QuillRAT"), _capability(3, "filename", "a.msi"),
                                             _capability(4, "filename", "b.msi")]
        cls.state["extraction"]["left_out"] = [_left(n) for n in (1, 2, 3)]
        self.errors = []
        self.page = self.browser.new_page(viewport={"width": 1440, "height": 900})
        self.page.on("pageerror", lambda e: self.errors.append(str(e)))
        self.page.goto(self.url)

    def tearDown(self):
        self.go_on.set()
        self.page.close()
        self.assertEqual(self.errors, [], "the page raised JavaScript errors")

    def ids(self, value):
        return self.page.locator("#xr-items .xi", has_text=value).locator(".xi-side input")

    def kind(self, name):
        return self.page.get_by_label(f"Enable to_ids for every {name}")

    def left(self, n):
        return self.page.locator("#xr-left li", has_text=f"left{n}.example")

    def status(self, text):
        self.page.wait_for_function("t => document.getElementById('xr-status').textContent.indexOf(t) === 0", arg=text)

    def test_the_checkbox_of_a_type_sets_to_ids_for_that_type_only(self):
        self.kind("filename").check()
        self.assertTrue(self.ids("a.msi").is_checked() and self.ids("b.msi").is_checked())
        self.assertFalse(self.ids("QuillRAT").is_checked())
        self.assertFalse(self.kind("malware").is_checked())
        self.ids("a.msi").uncheck()
        self.assertTrue(self.kind("filename").evaluate("e => e.indeterminate"), "some of the type have it")
        self.kind("filename").check()
        self.kind("filename").uncheck()
        self.assertFalse(self.ids("a.msi").is_checked() or self.ids("b.msi").is_checked())

    def test_a_value_is_marked_where_it_stands_on_its_own(self):
        self.state["blocks"][0]["text"] = (
            "To score victims, the Core (v1.0+) loads core_module and cores from example.com/gate.php. "
            "The core's C++ loader, \u00e9core, reads 11.2.3.4 and 1.2.3.4. \u65b0\u3057\u3044CORE\u306f")
        self.state["extraction"]["items"] = [_capability(n, "malware", value) for n, value in enumerate(
            ("core", "/gate.php", "C++", "1.2.3.4", "(v1.0+)"))]
        self.page.goto(self.url)
        self.assertEqual(self.page.locator("#xr-blocks .ent").all_inner_texts(),
                         ["Core", "(v1.0+)", "/gate.php", "core", "C++", "1.2.3.4", "CORE"])
        item = self.page.locator("#xr-items .xi").first
        item.click()
        self.assertEqual(item.locator(".xi-quote mark").all_inner_texts(), ["Core"])

    def test_the_diamond_stays_inside_its_card_with_a_long_list_of_values(self):
        self.state["extraction"]["items"] += [_capability(n, "malware", f"module_number_{n}") for n in range(10, 50)]
        self.page.goto(self.url)
        frame, card, grid = (self.page.locator(sel).bounding_box() for sel in (".xd-frame", "#xr-diamond", ".xd"))
        self.assertGreater(grid["height"], grid["width"])
        self.assertGreaterEqual(frame["x"], card["x"])
        self.assertLessEqual(frame["x"] + frame["width"], card["x"] + card["width"])
        self.assertAlmostEqual(frame["height"], grid["height"], delta=1, msg="it reaches the first and last vertex")

    def test_an_item_unticked_by_mistake_gets_its_to_ids_back(self):
        tick = self.page.get_by_label("Keep veriffication-redirect.com")
        tick.uncheck()
        self.assertFalse(self.ids("veriffication-redirect.com").is_checked())
        tick.check()
        self.assertTrue(self.ids("veriffication-redirect.com").is_checked())

    def test_an_item_deleted_in_the_editor_and_ticked_again_keeps_its_to_ids(self):
        self.state["extraction"]["items"][0].update(ticked=False, to_ids=True)
        self.page.reload()
        self.assertFalse(self.ids("veriffication-redirect.com").is_checked(), "it is not in the event")
        self.page.get_by_label("Keep veriffication-redirect.com").check()
        self.assertTrue(self.ids("veriffication-redirect.com").is_checked())

    def test_putting_back_takes_what_changed_in_the_editor_when_the_page_has_no_changes(self):
        self.state["extraction"]["items"][0]["to_ids"] = False
        self.go_on.set()
        self.left(1).locator("button").click()
        self.status("Put back, under the items")
        self.assertFalse(self.ids("veriffication-redirect.com").is_checked())

    def test_putting_back_greys_the_line_at_once_and_keeps_what_changes_meanwhile(self):
        for n in (1, 2, 3):
            self.left(n).locator("button").click()
            self.assertEqual(self.left(n).get_attribute("class"), "is-back")
            self.assertEqual(self.left(n).locator("button").count(), 0)
        self.assertEqual(self.page.locator("#xr-left-title").inner_text(), "Left out (0)")
        self.kind("filename").check()
        self.page.locator("#xr-save").click()
        self.go_on.set()
        self.status("Saved")
        self.assertEqual([d.get("put_back") for d in self.sent], [["l1"], ["l2", "l3"], None])
        self.assertNotIn("items", self.sent[0], "putting back does not save the rest of the review")
        self.assertEqual(self.page.locator("#xr-items .xi", has_text="left").count(), 3)
        self.assertTrue(self.ids("a.msi").is_checked())
        self.assertEqual([i["to_ids"] for i in self.state["extraction"]["items"]],
                         [True, False, True, True, False, False, False])
        self.assertEqual(self.page.locator("#xr-left li.is-back").count(), 3, "grey until the page is left")

    def test_a_change_made_while_a_save_runs_is_kept_and_still_to_be_saved(self):
        self.page.locator("#xr-save").click()
        self.kind("malware").check()
        self.go_on.set()
        self.page.wait_for_function("document.getElementById('xr-status').textContent === 'Not saved yet'")
        self.page.wait_for_load_state("networkidle")
        self.assertTrue(self.ids("QuillRAT").is_checked())
        self.assertFalse(self.state["extraction"]["items"][1]["to_ids"])

    def test_a_value_misp_refuses_gets_its_button_back(self):
        type(self).refuse = True
        self.go_on.set()
        self.left(1).locator("button").click()
        self.status("Not put back: MISP is away")
        self.assertEqual(self.left(1).locator("button").count(), 1)
        self.assertEqual(self.page.locator("#xr-left-title").inner_text(), "Left out (3)")


if __name__ == "__main__":
    unittest.main()
