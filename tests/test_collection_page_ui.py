"""Browser checks for how the list on Data collection loads and refreshes.

The page came with every event in it, so its filters did nothing for seconds and
all the events showed before the filtered list did. A refresh of the cache then
reloaded the page. The rows now come on their own: the page works meanwhile, no
event shows that the filters hide, and a refresh replaces the rows in the page,
keeping what is ticked, filtered and scrolled, once the analyst is done with
what is open. Also what the routes answer, which needs no browser.

The browser checks are opt-in and load Bootstrap from its CDN:

    ZSAZSA_UI_TESTS=1 python -m unittest tests.test_collection_page_ui
"""

import os
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

import requests

import config
from webapp import collection_cache, create_app, job_store, misp_store
from webapp.routes import data_collection

UI_TESTS = os.environ.get("ZSAZSA_UI_TESTS") == "1"
CHROME = os.environ.get("ZSAZSA_UI_CHROME") or None
SOURCES = [{"id": "scraper", "kind": "scraper", "label": "MISP scraper", "url": ""}]
BELGIUM = {"value": "Belgium", "tag": 'misp-galaxy:country="belgium"'}
TOTAL = 150


def _event(n, info="", tags=()):
    return {"uuid": f"00000000-0000-0000-0000-{n:012d}", "id": n, "source_id": "scraper", "orgc": "CIRCL",
            "info": info or f"Event {n}", "tags": list(tags), "date": f"2026-10-{n % 28 + 1:02d}"}


def _events():
    return [_event(n) for n in range(TOTAL - 2)] + [
        _event(900, "Rejected event", ['workflow:state="rejected"']),
        _event(901, "Ransomware story", ["tlp:green", 'zsazsa:report="11111111-1111-1111-1111-111111111111"',
                                         'workflow:state="incomplete"'])]


class Page(unittest.TestCase):
    def setUp(self):
        def no_network(*args, **kwargs):
            raise requests.ConnectionError("tests run offline")

        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.events = _events()
        self.status = {"scraper": {"last_fetch": time.time(), "error": "", "event_count": TOTAL}}
        for patcher in (
            mock.patch("requests.adapters.HTTPAdapter.send", no_network),
            mock.patch.object(config, "DB_FILE", str(Path(tmp.name) / "test.db"), create=True),
            mock.patch.object(config, "LOG_FILE", str(Path(tmp.name) / "test.log"), create=True),
            mock.patch.object(config, "MISP_SESSION_REDIRECT_TO_LOGIN", False),
            mock.patch.object(config, "DAILY_BRIEFING_TITLE_EXCLUSIONS", ["ransomware"], create=True),
            mock.patch.object(collection_cache, "start_worker"),
            mock.patch.object(collection_cache, "trigger_refresh", return_value=True),
            mock.patch.object(collection_cache, "get_events", side_effect=lambda *a, **k: [
                {**ev, "tags": list(ev["tags"])} for ev in self.events]),
            mock.patch.object(collection_cache, "get_source_status", side_effect=lambda: self.status),
            mock.patch.object(collection_cache, "interval_s", return_value=900),
            mock.patch.object(collection_cache, "get_flagged_uuids", return_value=set()),
            mock.patch.object(collection_cache, "get_extractions", return_value={}),
            mock.patch.object(job_store, "_command", return_value=None),
            mock.patch.object(misp_store, "list_briefings", return_value=[]),
            mock.patch.object(misp_store, "scope_galaxy_items", return_value={"geo": [BELGIUM]}),
            mock.patch.object(data_collection._matching, "get_requirements", return_value=([], [])),
            mock.patch.object(data_collection, "_sources", return_value=SOURCES),
        ):
            patcher.start()
            self.addCleanup(patcher.stop)
        self.app = create_app()


class TheRoutes(Page):
    def test_the_page_has_no_events_and_the_rows_have_them_all(self):
        client = self.app.test_client()
        page = client.get("/collection/").get_data(as_text=True)
        self.assertNotIn('class="event-row', page)
        self.assertIn("Loading events…", page)
        rows = client.get("/collection/rows").get_data(as_text=True)
        self.assertEqual(rows.count('<tr class="event-row'), TOTAL)
        self.assertEqual(rows.count(" data-pending-reject"), 1, "only the excluded title can be set aside")

    def test_refreshed_is_done_once_every_source_was_fetched_since(self):
        client = self.app.test_client()
        self.status = {"a": {"last_fetch": 200.0}, "b": {"last_fetch": 100.0}}
        self.assertFalse(client.get("/collection/refreshed?since=150").get_json()["done"])
        self.status["b"]["last_fetch"] = 160.0
        self.assertTrue(client.get("/collection/refreshed?since=150").get_json()["done"])
        self.status = {}
        self.assertFalse(client.get("/collection/refreshed?since=150").get_json()["done"])
        for since in ("", "?since=", "?since=yesterday"):
            self.assertEqual(client.get("/collection/refreshed" + since).status_code, 400)


@unittest.skipUnless(UI_TESTS, "set ZSAZSA_UI_TESTS=1 to run the browser checks")
class InTheBrowser(Page):
    @classmethod
    def setUpClass(cls):
        from playwright.sync_api import sync_playwright

        cls._playwright = sync_playwright().start()
        cls.addClassCleanup(cls._playwright.stop)
        cls.browser = cls._playwright.chromium.launch(executable_path=CHROME)
        cls.addClassCleanup(cls.browser.close)

    def setUp(self):
        from werkzeug.serving import make_server

        super().setUp()
        server = make_server("127.0.0.1", 0, self.app, threaded=True)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(thread.join)
        self.addCleanup(server.shutdown)
        self.url = f"http://127.0.0.1:{server.server_port}/collection/"
        self.errors = []
        self.page = self.browser.new_page(viewport={"width": 1440, "height": 900})
        self.addCleanup(self.page.close)
        self.page.on("pageerror", lambda e: self.errors.append(str(e)))
        self.addCleanup(lambda: self.assertEqual(self.errors, [], "the page raised JavaScript errors"))

    def shown(self):
        return self.page.locator("#events-tbody .event-row:visible")

    def open(self, query=""):
        self.page.goto(self.url + query)
        self.shown().first.wait_for()
        self.page.evaluate("window.samePage = true")

    def row(self, n):
        return self.page.locator(f'.event-row[data-uuid="{_event(n)["uuid"]}"]')

    def reload_table(self):
        with self.page.expect_response("**/collection/rows"):
            self.page.evaluate("zsazsaCollectionReload('Table updated.')")
        self.page.get_by_text("Table updated.").wait_for()
        self.assertTrue(self.page.evaluate("window.samePage"), "the page was loaded again")

    def test_the_filters_work_before_the_events_are_there(self):
        """And nothing shows that they hide: it was all events first."""
        held = []
        self.page.route("**/collection/rows", lambda route: held.append(route))
        self.page.goto(self.url)
        self.page.get_by_text("Loading events…").wait_for()
        self.page.locator("#search-input").fill("ransomware")
        self.page.locator("#clear-filters-btn").wait_for()
        self.page.evaluate("""() => {
            window.most = 0;
            const look = () => {
                window.most = Math.max(window.most, [...document.querySelectorAll('.event-row')].filter(r => r.offsetHeight).length);
                requestAnimationFrame(look);
            };
            look();
        }""")
        held[0].continue_()
        self.shown().first.wait_for()
        self.page.wait_for_timeout(200)
        self.assertEqual(self.page.evaluate("window.most"), 1)
        self.assertEqual(self.page.locator("#visible-count").inner_text(), "1")
        self.assertFalse(self.page.get_by_text("Loading events…").is_visible())

    def test_what_a_row_offers_works(self):
        self.open()
        self.assertEqual(self.page.locator("#visible-count").inner_text(), str(TOTAL - 1), "the rejected one is hidden")
        self.assertEqual(self.page.locator(".source-toggle-badge").inner_text(), str(TOTAL - 1))
        self.assertEqual(self.shown().count(), 100)
        self.page.locator("#search-input").fill("ransomware")
        row = self.row(901)
        self.page.route("**/flag", lambda r: r.fulfill(json={"ok": True, "flagged": True}))
        row.locator(".flag-review-btn").click()
        self.page.locator('.event-row[data-flagged="true"]').wait_for()
        row.locator(".cti-eval-btn").click()
        self.page.locator(".cti-eval-panel-close").click()
        row.locator(".tlp-badge").click()
        self.assertIn("tlp:green", self.page.locator("#active-tag-chips").inner_text())
        self.assertEqual(self.page.evaluate("""() => {
            const link = document.querySelector('.event-row .chip-report');
            let followed;
            document.addEventListener('click', e => { followed = !e.defaultPrevented; e.preventDefault(); }, {once: true});
            link.click();
            return followed;
        }"""), True, "the link to the threat report filtered on nothing instead of opening it")
        self.page.route("**/preview?*", lambda r: r.fulfill(json={"ok": True, "event": {"info": "Preview"}, "reports": []}))
        row.locator(".event-preview-link").last.click()
        self.page.locator("#event-preview-title", has_text="Preview").wait_for()

    def test_a_scope_tag_set_in_the_list_filters_like_the_others(self):
        self.open("?event=" + _event(901)["uuid"])
        self.page.route("**/scope-tag", lambda r: r.fulfill(json={"ok": True}))
        self.row(901).locator('.scope-btn[data-scope-type="geo"]').click()
        self.page.locator(".scope-item input").check()
        self.page.locator(".scope-apply-btn").click()
        self.row(901).locator(".chip-galaxy-geo").click()
        self.assertIn(BELGIUM["tag"], self.page.locator("#active-tag-chips").inner_text())
        self.assertEqual(self.shown().count(), 1)

    def test_a_refresh_replaces_the_rows_and_keeps_the_rest(self):
        self.open()
        self.page.locator("#tags-toggle-btn").click()
        self.page.locator("#load-more-btn").click()
        self.row(5).locator(".event-row-cb").check()
        self.page.evaluate("window.scrollTo(0, 700)")
        self.events = [_event(5, "Event 5, changed")] + [ev for ev in self.events if ev["id"] != 5] + [
            _event(950, "Newcomer", ["new:tag"])]
        self.reload_table()
        self.assertIn("Event 5, changed", self.row(5).inner_text())
        self.assertTrue(self.row(5).locator(".event-row-cb").is_checked())
        self.assertEqual(self.page.locator("#selected-count").inner_text(), "1")
        self.assertEqual(self.page.evaluate("window.scrollY"), 700)
        self.assertGreater(self.shown().count(), 100)
        self.assertTrue(self.page.locator("#alt4-tags-panel").is_visible())
        self.page.locator('#tag-cloud .tag-pill[data-tag="new:tag"]').click()
        self.assertEqual(self.shown().count(), 1, "a tag that came with the refresh filters as the others do")

    def test_a_refresh_waits_for_a_panel_open_in_a_row(self):
        self.open()
        self.row(27).locator(".cti-eval-btn").click()
        self.page.evaluate("zsazsaCollectionReload('Table updated.')")
        self.page.wait_for_timeout(1500)
        self.assertTrue(self.page.locator(".cti-eval-panel-row").is_visible())
        self.page.locator(".cti-eval-panel-close").click()
        self.page.get_by_text("Table updated.").wait_for()

    def test_a_refresh_waits_for_the_typing_and_not_for_the_cursor(self):
        self.open()
        self.page.evaluate("document.addEventListener('input', () => { window.typedAt = performance.now(); })")
        self.events.append(_event(950, "Newcomer"))
        self.page.locator("#search-input").press_sequentially("newcomer")
        self.reload_table()
        self.assertGreaterEqual(self.page.evaluate("performance.now() - typedAt"), 2000)
        self.assertEqual(self.shown().count(), 1)
        self.assertEqual(self.page.evaluate("[document.activeElement.id, document.activeElement.value]"),
                         ["search-input", "newcomer"])

    def test_the_automatic_refresh_takes_the_rows_once_the_sources_are_fetched(self):
        """It reloaded the page four seconds later, fetched or not."""
        self.status["scraper"]["last_fetch"] = time.time() - 2000
        answers = [{"ok": True, "done": False}, {"ok": True, "done": True}]
        self.page.route("**/collection/refreshed?*", lambda r: r.fulfill(json=answers.pop(0)))
        self.page.goto(self.url)
        self.shown().first.wait_for()
        self.page.evaluate("window.samePage = true")
        self.status["scraper"]["last_fetch"] = time.time()
        self.events.append(_event(950, "Newcomer"))
        self.page.locator("#search-input").fill("newcomer")
        self.shown().first.wait_for(timeout=15000)
        self.assertEqual(answers, [])
        self.assertTrue(self.page.evaluate("window.samePage"))
        self.assertIn("next in", self.page.locator("#refresh-countdown").inner_text())

    def test_the_automatic_refresh_survives_a_request_that_fails(self):
        """One bad gateway, and the list stayed old until the next refresh."""
        self.status["scraper"]["last_fetch"] = time.time() - 2000
        self.page.route("**/collection/refreshed?*", lambda r: r.fulfill(status=502, body="Bad gateway"), times=1)
        self.page.goto(self.url)
        self.shown().first.wait_for()
        self.status["scraper"]["last_fetch"] = time.time() + 60
        self.events.append(_event(950, "Newcomer"))
        self.page.locator("#search-input").fill("newcomer")
        self.shown().first.wait_for(timeout=15000)

    def test_a_summary_started_while_the_rows_are_fetched_keeps_its_row(self):
        """The rows on their way do not know of it, and gave its buttons back."""
        with mock.patch.object(data_collection, "_may_summarise", return_value=True):
            self.events[27]["source_report_count"] = 1
            self.open()
            held = []
            self.page.route("**/collection/rows", lambda r: held.append(r) if not held else r.continue_())
            with self.page.expect_request("**/collection/rows"):
                self.page.evaluate("zsazsaCollectionReload('Table updated.')")
            self.page.route("**/summarise", lambda r: r.fulfill(json={"ok": True, "job_id": "job-7"}))
            self.page.route("**/pipeline/run/job-7", lambda r: r.fulfill(json={"ok": True, "job": {"status": "running"}}))
            self.row(27).locator(".create-summary-btn").click()
            self.page.locator('.event-actions[data-busy-job="job-7"]').wait_for()
            with mock.patch.object(data_collection, "_events_being_summarised",
                                   return_value={_event(27)["uuid"]: "job-7"}):
                held[0].fulfill(status=200, content_type="text/html",
                                body=self.app.test_client().get("/collection/rows").get_data(as_text=True)
                                .replace('data-busy-job="job-7"', ""))
                self.page.get_by_text("Table updated.").wait_for()
            self.assertEqual(self.row(27).locator(".event-actions").get_attribute("data-busy-job"), "job-7")
            self.assertTrue(self.row(27).locator(".flag-review-btn").is_disabled())

    def test_the_excluded_titles_are_set_aside_in_the_page(self):
        """Also while the analyst filters on, which looked for a count that the
        button did not have while it worked."""
        self.open()
        button = self.page.locator("#bulk-reject-btn")
        self.assertEqual(" ".join(button.inner_text().split()), "Set aside 1 event matching exclusions")
        self.page.on("dialog", lambda d: d.accept())
        held = []
        self.page.route("**/bulk-reject-excluded", lambda r: held.append(r))
        with self.page.expect_request("**/bulk-reject-excluded") as asked:
            button.click()
        self.assertEqual(asked.value.post_data_json, {"uuids": [_event(901)["uuid"]]})
        self.page.locator("#date-dd-btn").click()
        self.page.locator('[data-date-filter="older-7d"]').click()
        self.events[-1]["tags"].append('workflow:state="rejected"')
        held[0].fulfill(json={"ok": True, "rejected": 1, "dismissed": 0, "errors": 0, "message": "1 event(s) set to rejected"})
        self.page.get_by_text("1 event(s) set to rejected").wait_for()
        self.assertFalse(button.is_visible(), "nothing is left to set aside")
        self.assertTrue(self.page.evaluate("window.samePage"))

    def test_events_that_do_not_load_can_be_tried_again(self):
        self.page.route("**/collection/rows", lambda r: r.fulfill(status=500, body="<h1>Error</h1>"), times=1)
        self.page.goto(self.url)
        self.page.get_by_text("The events could not be loaded").wait_for()
        self.assertFalse(self.page.get_by_text("Loading events…").is_visible())
        self.page.get_by_role("button", name="Try again").click()
        self.shown().first.wait_for()
        self.assertFalse(self.page.get_by_text("The events could not be loaded").is_visible())

    def test_a_reload_comes_back_to_what_was_left(self):
        self.open()
        self.page.locator("#load-more-btn").click()
        self.row(5).locator(".event-row-cb").check()
        self.page.evaluate("window.scrollTo(0, 700)")
        self.page.reload()
        self.shown().first.wait_for()
        self.assertTrue(self.row(5).locator(".event-row-cb").is_checked())
        self.page.wait_for_function("window.scrollY === 700")
        self.assertGreater(self.shown().count(), 100)

    def test_a_link_to_an_event_shows_it_also_over_a_preset(self):
        """A loaded preset set its own filters over the ones of the link."""
        self.open()
        self.page.evaluate("""sessionStorage.setItem('zsazsa_collection_active_preset',
                                JSON.stringify({name: 'Mine', state: {q: 'event 12'}}))""")
        self.page.goto(self.url + "?event=" + _event(901)["uuid"])
        self.shown().first.wait_for()
        self.assertEqual(self.shown().evaluate_all("rows => rows.map(r => r.dataset.uuid)"), [_event(901)["uuid"]])

    def test_clear_lets_go_of_the_preset_too(self):
        """The preset stayed, marked modified, and brought its filters back on the next visit."""
        self.open()
        self.page.evaluate("""sessionStorage.setItem('zsazsa_collection_active_preset',
                                JSON.stringify({name: 'Mine', state: {q: 'event 12'}}))""")
        self.open()
        self.page.locator("#preset-active-indicator").wait_for()
        self.page.locator("#clear-filters-btn").click()
        self.assertFalse(self.page.locator("#preset-active-indicator").is_visible())
        self.open()
        self.assertEqual(self.page.locator("#search-input").input_value(), "")
        self.assertFalse(self.page.locator("#preset-active-indicator").is_visible())

    def test_an_empty_cache_says_so(self):
        self.events = []
        self.page.goto(self.url)
        self.page.get_by_text("No events in cache yet.").wait_for()
        self.assertEqual(self.page.locator("#visible-count").inner_text(), "0")


if __name__ == "__main__":
    unittest.main()
