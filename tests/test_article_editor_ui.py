"""Browser checks for the pickers of an extracted event's editor.

Ticking a country, from the list the scope panel on Data collection offers,
and pressing Apply adds it to the draft. What the event has already shows as
on Data collection: ticked, and as a chip in the panel, and unticking it
removes it on Apply. A push closes its dialog and the page opens on the line
that says where the event went. Apply sent what was
ticked when the panel was drawn, which was nothing, and the page answered
"Give a tag.". A tag MISP allows only as a local one goes as local. The panel
has the markup and the Apply button of the scope panel on Data collection.
Threat level and Analysis ask for a review until they are set.

MISP is stubbed, so these need no MISP, but they drive a real Chromium and
are opt-in like the other browser checks:

    ZSAZSA_UI_TESTS=1 python -m unittest tests.test_article_editor_ui
"""

import os
import tempfile
import threading
import unittest
from pathlib import Path

UI_TESTS = os.environ.get("ZSAZSA_UI_TESTS") == "1"
CHROME = os.environ.get("ZSAZSA_UI_CHROME") or None

BELGIUM = 'misp-galaxy:country="belgium"'
FRANCE = 'misp-galaxy:country="france"'
TODO = 'workflow:todo="review"'


TARGET = {"id": "community-misp", "label": "Community MISP", "url": "https://community-misp.example", "own": False, "here": False,
          "credit": False}
CHECK = {"target": {"id": "community-misp", "label": "Community MISP", "own": False, "here": False}, "has_article": True,
         "counts": {"attributes": 1, "objects": 0, "galaxies": 1, "references": 0, "reports": 0, "to_ids": 0},
         "pushed_before": False, "warninglists": {}, "unknown_tags": [], "tlp": "clear", "article_tlp": "clear",
         "global_tags": [], "local_tags": [], "own_tags": []}


def _draft(draft):
    event = draft()
    event.add_tag(BELGIUM)
    return event


@unittest.skipUnless(UI_TESTS, "set ZSAZSA_UI_TESTS=1 to run the browser checks")
class ThePickersInTheBrowser(unittest.TestCase):
    pushes = []

    @classmethod
    def _push(cls, uuid, data, user, may_publish):
        url = "https://community-misp.example/events/view/" + uuid
        cls.pushes.append({"label": "Community MISP", "at": "2026-11-30T10:00:00", "by": "a@b", "published": True,
                           "record": bool(data.get("record")), "url": url})
        return {"ok": True, "published": True, "target": "Community MISP", "notes": [], "url": url,
                "message": "Pushed to Community MISP and published"}

    @classmethod
    def setUpClass(cls):
        from unittest import mock

        from playwright.sync_api import sync_playwright
        from werkzeug.serving import make_server

        import config
        from tests.test_article_events import draft, state
        from webapp import article_events, audit, collection_cache, create_app, job_store, misp_session, misp_store
        from webapp.routes import article_events as routes

        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        # As the real one, it answers with the draft as the editor shows it.
        cls.edit_tag = mock.Mock(side_effect=lambda uuid, data, user: article_events.editor_view(_draft(draft)))
        patchers = [mock.patch.object(config, "DB_FILE", str(Path(tmp.name) / "test.db"), create=True),
                    mock.patch.object(config, "LOG_FILE", str(Path(tmp.name) / "test.log"), create=True),
                    mock.patch.object(config, "MISP_SESSION_REDIRECT_TO_LOGIN", False),
                    mock.patch.object(config, "MISP_SESSION_COOKIE_NAME", "MISP-test", create=True),
                    mock.patch.object(collection_cache, "start_worker"),
                    mock.patch.object(job_store, "_command", return_value=None),
                    mock.patch.object(audit, "record"),
                    mock.patch.object(misp_session, "current_user_can_publish", return_value=True),
                    mock.patch.object(article_events, "get_draft", side_effect=lambda uuid: _draft(draft)),
                    mock.patch.object(article_events, "load_state", side_effect=lambda event: state()),
                    mock.patch.object(article_events, "changes", return_value=[]),
                    mock.patch.object(article_events, "public_targets", return_value=[TARGET]),
                    mock.patch.object(article_events, "push_check", return_value=CHECK),
                    mock.patch.object(article_events, "push", side_effect=cls._push),
                    mock.patch.object(article_events, "push_history", side_effect=lambda event, state: list(cls.pushes)),
                    mock.patch.object(misp_store, "scope_galaxy_items", return_value={
                        "geo": [{"value": "Belgium", "tag": BELGIUM}, {"value": "France", "tag": FRANCE}],
                        "sectors": [], "threat_actors": [], "mitre": []}),
                    mock.patch.object(article_events, "galaxy_clusters", return_value=[]),
                    mock.patch.object(article_events, "tag_suggestions", return_value=[
                        {"name": TODO, "local_only": True, "taxonomy": True}]),
                    mock.patch.dict(routes._EDITS, {"tag": cls.edit_tag})]
        for patcher in patchers:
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
        from tests.test_article_events import DRAFT
        cls.url = f"{cls.base_url}/collection/extract/{DRAFT}/event"

    def setUp(self):
        self.edit_tag.reset_mock()
        self.errors = []
        self.page = self.browser.new_page(viewport={"width": 1440, "height": 900})
        self.page.on("pageerror", lambda e: self.errors.append(str(e)))
        self.page.goto(self.url)

    def tearDown(self):
        self.page.close()
        self.assertEqual(self.errors, [], "the page raised JavaScript errors")

    def pick(self, label):
        self.page.locator("#ed-pickers button", has_text=label).click()
        return self.page.locator("#ed-panel")

    def apply(self, panel):
        panel.locator(".scope-apply-btn").click()
        self.page.wait_for_function("document.getElementById('ed-status').textContent.indexOf('Sav') === 0 "
                                    "&& document.getElementById('ed-status').textContent !== 'Saving…'")
        self.assertNotIn("Give a tag", self.page.locator("#ed-status").inner_text())

    def test_a_push_closes_the_dialog_and_the_page_says_where_the_event_went(self):
        """The dialog stayed open with its answer, and the page it went back to
        looked as if nothing had happened."""
        self.pushes.clear()
        self.page.locator("button[data-bs-target='#xr-push-modal']").first.click()
        go = self.page.locator("#xr-push-go")
        self.page.wait_for_function("!document.getElementById('xr-push-go').disabled")
        self.assertFalse(self.page.locator("#xr-record").is_checked(), "zsazsa's record stays behind by default")
        go.click()
        self.page.wait_for_url("**#pushed")
        line = self.page.locator("#pushed")
        line.wait_for()
        self.assertIn("Pushed to Community MISP and published", line.inner_text())
        self.assertEqual(line.locator("a.btn").get_attribute("href"), self.pushes[0]["url"])
        self.assertFalse(self.page.locator("#xr-push-modal").is_visible())

    def test_threat_level_and_analysis_ask_for_a_review_until_they_are_set(self):
        for name, other in (("Threat level", "High"), ("Analysis", "Completed")):
            box = self.page.locator("#ed-event .ed-fields > div", has_text=name)
            note = box.locator(".ed-review")
            self.assertTrue(note.is_visible(), name)
            box.locator("select").select_option(label=other)
            self.assertFalse(note.is_visible(), name)

    def test_a_ticked_country_is_applied(self):
        panel = self.pick("Country")
        apply = panel.locator(".scope-apply-btn")
        self.assertEqual(apply.get_attribute("class"), "btn btn-xs btn-success scope-apply-btn ms-2",
                         "the Apply button of the scope panel on Data collection")
        self.assertTrue(apply.is_disabled())
        panel.locator("label.scope-item", has_text="France").locator("input").check()
        self.assertEqual(panel.locator(".scope-selected-chips .scope-chip").count(), 2)
        self.apply(panel)
        data = self.edit_tag.call_args.args[1]
        self.assertEqual((data["names"], data["drop"], data["local"]), ([FRANCE], [], False))

    def test_what_the_event_has_is_ticked_and_a_chip_and_unticking_it_removes_it(self):
        panel = self.pick("Country")
        belgium = panel.locator("label.scope-item", has_text="Belgium").locator("input")
        self.assertTrue(belgium.is_checked())
        self.assertEqual(panel.locator(".scope-selected-chips .scope-chip").all_text_contents(), ["belgium\u00d7"])
        self.assertTrue(panel.locator(".scope-apply-btn").is_disabled(), "nothing changed yet")
        belgium.uncheck()
        self.assertEqual(panel.locator(".scope-selected-chips .scope-chip").count(), 0)
        self.apply(panel)
        data = self.edit_tag.call_args.args[1]
        self.assertEqual((data["names"], data["drop"]), ([], [BELGIUM]))

    def test_the_malware_picker_shows_the_malware_the_event_has(self):
        panel = self.pick("Malware")
        self.assertEqual(panel.locator(".scope-selected-chips .scope-chip").all_text_contents(), ["Satacom\u00d7"])

    def test_a_tag_allowed_only_local_is_marked_and_the_choice_is_sent(self):
        panel = self.pick("Tags")
        item = panel.locator("label.scope-item", has_text="todo=")
        self.assertIn("local only", item.inner_text().lower())
        panel.locator("button", has_text="Local").click()
        panel.locator("label.scope-item", has_text="todo=").locator("input").check()
        self.apply(panel)
        data = self.edit_tag.call_args.args[1]
        self.assertEqual((data["names"], data["local"]), ([TODO], True))


if __name__ == "__main__":
    unittest.main()
