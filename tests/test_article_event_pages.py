"""The pages and routes of an article extracted into a MISP event.

Pins that the article's page on Data collection offers "Create a MISP event"
under Create product only for an event with an article, one zsazsa would read,
and links to its draft once the collection cache lists one; that its Create
product has every action of the one on Data collection, in the same order,
the threat landscape queue among them unless the event is in it already;
that the review, the editor and every change refuse an id that is not an
extraction draft; that the push passes on whether the analyst may publish,
and answers the dialog in JSON when MISP refuses a change;
that the extraction job is one per article; and that the setting "Allow
pushing extracted events" is saved with a server.

MISP is an autospec of PyMISP where one is needed; the databases and the log
are temporary, the collection cache lists no extraction unless a test says so,
and the jobs stay in memory.

    python -m unittest tests.test_article_event_pages
"""

import tempfile
import unittest
from pathlib import Path
from unittest import mock

from bs4 import BeautifulSoup
from pymisp import MISPEvent

import config
from webapp import article_events, collection_cache, create_app, job_store
from webapp.routes import article_events as routes
from webapp.routes import data_collection

from tests.test_article_events import DRAFT, SOURCE, draft, state

SRC = {"id": "scraper", "kind": "scraper", "label": "MISP scraper", "url": "https://scraper.example"}


class Pages(unittest.TestCase):
    def setUp(self):
        tmp = self.enterContext(tempfile.TemporaryDirectory())
        for patch in (
            mock.patch.object(config, "DB_FILE", str(Path(tmp) / "test.db"), create=True),
            mock.patch.object(config, "LOG_FILE", str(Path(tmp) / "test.log"), create=True),
            mock.patch.object(config, "MISP_SESSION_COOKIE_NAME", "MISP-test", create=True),
            mock.patch.object(config, "MISP_SESSION_REDIRECT_TO_LOGIN", False),
            mock.patch.object(collection_cache, "start_worker"),
            mock.patch.object(collection_cache, "get_extractions", return_value={}),
            mock.patch.object(job_store, "_command", return_value=None),
            mock.patch.object(article_events, "public_targets", return_value=[]),
        ):
            self.enterContext(patch)
        job_store._memory.clear()
        self.addCleanup(job_store._memory.clear)
        self.client = create_app().test_client()
        with self.client.session_transaction() as session:
            session["_csrf_token"] = "tok"

    def post(self, path, body):
        return self.client.post(path, json=body, headers={"X-CSRF-Token": "tok"})

    def article_page(self, extraction, tags=()):
        event = MISPEvent()
        event.from_dict(uuid=SOURCE, id="10562", info="ROMULUS ClickFix Attacks", date="2026-11-20")
        for name in tags:
            event.add_tag(name)
        reports = [{"name": "Report from raw HTML", "content": "The article.", "date": "", "tags": []}]
        with mock.patch.object(data_collection, "_find_source", return_value=SRC), \
             mock.patch.object(data_collection, "_event_with_reports", return_value=(event, reports, None)), \
             mock.patch.object(data_collection, "_draft_briefings", return_value=[]), \
             mock.patch.object(data_collection, "_extraction", return_value=extraction):
            response = self.client.get(f"/collection/{SOURCE}?source=scraper")
        self.assertEqual(response.status_code, 200)
        return BeautifulSoup(response.data, "html.parser")

    def test_the_article_page_offers_the_extraction_and_then_links_its_draft(self):
        page = self.article_page({"job": "", "has_article": True})
        button = page.find(id="xr-start")
        self.assertEqual((button["data-uuid"], button["data-source"]), (SOURCE, "scraper"))
        page = self.article_page({"job": "", "has_article": True,
                                  "draft": {"uuid": DRAFT, "state": "review", "pushed_to": ""}})
        self.assertIsNone(page.find(id="xr-start"))
        self.assertTrue(page.find("a", href=f"/collection/extract/{DRAFT}"))
        self.assertIsNone(self.article_page({"job": "", "has_article": False}).find(id="xr-start"))

    def test_create_product_has_every_action_of_data_collection(self):
        page = self.article_page({"job": "", "has_article": True})
        menu = page.find(id="xr-start").find_parent("ul")
        self.assertEqual([item.get_text(" ", strip=True) for item in menu.select(".dropdown-item")],
                         ["Add to daily briefing (new)", "Add to existing draft briefing", "Flash intel alert",
                          "Vulnerability advisory", "Detection engineering request", "Add to threat landscape queue",
                          "Start new campaign", "Add to existing campaign", "Create a MISP event"])
        queue = page.find(id="queue-for-tlr-item")
        self.assertEqual((queue["data-url"], queue["data-uuid"], queue["data-source"]),
                         ("/collection/queue-for-tlr", SOURCE, "scraper"))
        self.assertFalse(queue.has_attr("disabled"))
        none = self.article_page({"job": "", "has_article": False})
        [unusable] = [b for b in none.select("button.dropdown-item") if "Create a MISP event" in b.get_text()]
        self.assertTrue(unusable.has_attr("disabled"))
        self.assertIn("(no article to extract)", unusable.get_text())

    def test_an_event_in_the_threat_landscape_queue_is_not_queued_again(self):
        queued = self.article_page({"job": "", "has_article": True}, tags=[collection_cache.TLR_QUEUE_TAG])
        item = queued.find(id="queue-for-tlr-item")
        self.assertTrue(item.has_attr("disabled"))
        self.assertIn("(in the queue)", item.get_text())
        self.assertTrue(queued.find("form", action="/products/threat-landscape/remove-from-queue"))

    def test_the_article_page_offers_a_campaign(self):
        page = self.article_page({"job": "", "has_article": True})
        self.assertEqual([i["data-campaign-mode"] for i in page.select(".campaign-item")], ["new", "existing"])
        self.assertTrue(page.find(id="campaign-modal"))

    def preview(self, reports, listed=None):
        event = MISPEvent()
        event.from_dict(uuid=SOURCE, id="10562", info="ROMULUS ClickFix Attacks", date="2026-11-20")
        with mock.patch.object(data_collection, "_find_source", return_value=SRC), \
             mock.patch.object(data_collection, "_event_with_reports", return_value=(event, reports, None)), \
             mock.patch.object(data_collection, "_lookup_event", return_value=None), \
             mock.patch.object(collection_cache, "get_extractions", return_value={SOURCE: listed} if listed else {}), \
             mock.patch.object(article_events, "find_draft") as find_draft:
            response = self.client.get(f"/collection/{SOURCE}/preview?source=scraper")
        self.assertEqual(response.status_code, 200)
        find_draft.assert_not_called()
        return response.get_json()["extraction"]

    def test_the_preview_on_data_collection_offers_the_extraction(self):
        """Selecting an event on Data collection opens the preview, not the
        article's page, so the preview says what the button should be."""
        article = {"name": "Report from raw HTML", "content": "The article.", "date": "", "tags": []}
        summary = {"name": "[AI-Summary] Report from raw HTML", "content": "A summary.", "date": "", "tags": []}
        self.assertEqual(self.preview([article, summary]), {"job": "", "has_article": True})
        self.assertFalse(self.preview([summary])["has_article"], "a summary of zsazsa's own is no article")
        found = self.preview([article], listed={"draft": DRAFT, "pushed_to": "", "pushed_url": ""})
        self.assertEqual(found["review_url"], f"/collection/extract/{DRAFT}")
        self.assertEqual((found["draft"]["uuid"], found["draft"]["state"]), (DRAFT, "review"))
        found = self.preview([article], listed={"draft": DRAFT, "pushed_to": "Community MISP",
                                                "pushed_url": f"https://community.example/events/view/{DRAFT}"})
        self.assertEqual((found["draft"]["state"], found["draft"]["pushed_to"]), ("pushed", "Community MISP"))

    def test_a_rejection_note_is_no_article_to_extract(self):
        """The button was offered for an event whose only report was the
        analyser's rejection note, and the job then failed: the page has to
        take the report the extraction reads."""
        note = {"name": f"{collection_cache.REJECTION_PREFIX} not relevant", "content": "Rejected.", "date": "",
                "tags": []}
        self.assertFalse(self.preview([note])["has_article"])

    def test_the_manual_entry_page_has_the_button(self):
        entry = {"uuid": SOURCE, "id": "10579", "info": "ARTEX", "date": "2026-11-21", "tags": [], "attributes": [],
                 "source_provider": "", "reports": [{"name": "ARTEX", "content": "The article.", "date": ""}]}
        with mock.patch.object(data_collection.misp_store, "get_manual_collection_event", return_value=entry), \
             mock.patch.object(data_collection.collection_cache, "get_events_by_uuids",
                               return_value=[{"uuid": SOURCE, "source_id": "manual-newsletter"}]), \
             mock.patch.object(data_collection, "_find_source", return_value={**SRC, "id": "manual-newsletter", "kind": "manual"}), \
             mock.patch.object(data_collection, "_lookup_event", return_value=None):
            response = self.client.get(f"/collection/manual/{SOURCE}", environ_overrides={"SCRIPT_NAME": "/zsazsa"})
        page = BeautifulSoup(response.data, "html.parser")
        button = page.find(id="xr-start")
        self.assertEqual((button["data-uuid"], button["data-source"]), (SOURCE, "manual-newsletter"))
        self.assertEqual(button["data-url"], "/zsazsa/collection/extract/start")
        # The job only knows the draft's uuid: the review it opens is built
        # here, behind the prefix the proxy gives zsazsa, which the job had lost.
        self.assertIn('"/zsazsa/collection/extract/DRAFT"', response.get_data(as_text=True))

    def test_an_id_that_is_no_draft_is_not_found_on_any_page_or_route(self):
        with mock.patch.object(article_events, "get_draft", return_value=None):
            for path in ("", "/event", "/misp.json", "/push/check?target=x", "/tags?q=tl"):
                self.assertEqual(self.client.get(f"/collection/extract/{SOURCE}{path}").status_code, 404, path)
            for path in ("/review", "/event/attribute", "/event/tag", "/push", "/again"):
                self.assertEqual(self.post(f"/collection/extract/{SOURCE}{path}", {}).status_code, 404, path)

    def test_a_draft_without_its_state_says_so_on_every_page(self):
        """The editor and Extract again answered a draft whose state was lost
        with a server error, where the review says what to do."""
        lost = article_events.ExtractionError("The draft has no extraction state. Extract the article again.")
        with mock.patch.object(article_events, "get_draft", return_value=draft()), \
             mock.patch.object(article_events, "load_state", side_effect=lost):
            for response in (self.client.get(f"/collection/extract/{DRAFT}"),
                             self.client.get(f"/collection/extract/{DRAFT}/event"),
                             self.post(f"/collection/extract/{DRAFT}/again", {})):
                self.assertEqual(response.status_code, 409, response.request.path)

    def test_the_review_and_the_editor_show_the_draft(self):
        with mock.patch.object(article_events, "get_draft", return_value=draft()), \
             mock.patch.object(article_events, "load_state", return_value=state()), \
             mock.patch.object(data_collection, "_find_source", return_value=SRC), \
             mock.patch.object(article_events, "changes", return_value=[]), \
             mock.patch.object(routes.misp_store, "scope_galaxy_items", return_value={}):
            review = self.client.get(f"/collection/extract/{DRAFT}")
            editor = self.client.get(f"/collection/extract/{DRAFT}/event")
        self.assertEqual((review.status_code, editor.status_code), (200, 200))
        self.assertIn(b"xr-data", review.data)
        self.assertIn(b"veriffication-redirect.com", editor.data)
        self.assertNotIn(b"extraction-1.json", editor.data, "zsazsa's state is not part of the event shown")
        for page in (review, editor):
            self.assertIsNone(BeautifulSoup(page.data, "html.parser").find("select", id="xr-tlp"),
                              "the event goes out under its own TLP, so the push offers no other")
            self.assertNotIn(b"'switch'", page.data, "a checkbox is a checkbox, as everywhere in zsazsa")

    def review_page(self, **patches):
        with mock.patch.object(article_events, "get_draft", return_value=draft()), \
             mock.patch.object(article_events, "load_state", return_value=state()), \
             mock.patch.object(data_collection, "_find_source", return_value=SRC), \
             mock.patch.multiple(article_events, **patches):
            return BeautifulSoup(self.client.get(f"/collection/extract/{DRAFT}").data, "html.parser")

    def test_the_review_says_a_push_was_in_utc(self):
        """The time of a push is UTC, and the page cut the "UTC" off."""
        pushes = [{"label": "Community MISP", "at": "2026-12-02 10:15 UTC", "by": "a@b", "published": False,
                   "record": False, "url": ""}]
        page = self.review_page(push_history=mock.Mock(return_value=pushes))
        self.assertIn("2026-12-02 10:15 UTC", page.find(id="pushed").get_text())

    def test_extract_again_follows_the_job_that_is_still_going(self):
        job = job_store.create_job(article_events.JOB_ACTION, label="Extract")
        job_store.update_job(job["id"], entity=SOURCE)
        again = self.review_page(push_history=mock.Mock(return_value=[])).find(id="xr-again")
        self.assertEqual((again["data-job"], again["data-url"]), (job["id"], f"/collection/extract/{DRAFT}/again"))
        job_store.update_job(job["id"], status="completed")
        page = self.review_page(push_history=mock.Mock(return_value=[]))
        self.assertEqual(page.find(id="xr-again")["data-job"], "")
        self.assertIsNotNone(page.find(class_="xr-progress"), "the steps of an extraction started here are shown")

    def test_a_server_that_does_not_answer_the_push_check_is_a_bad_gateway(self):
        for error, status in ((article_events.TargetUnreachable("Community MISP did not answer."), 502),
                              (article_events.ExtractionError("zsazsa may not push to that server."), 400)):
            with mock.patch.object(article_events, "get_draft", return_value=draft()), \
                 mock.patch.object(article_events, "push_check", side_effect=error):
                response = self.client.get(f"/collection/extract/{DRAFT}/push/check?target=x")
            self.assertEqual((response.status_code, response.get_json()["error"]), (status, str(error)))

    def test_the_push_says_whether_the_analyst_may_publish(self):
        with mock.patch.object(article_events, "get_draft", return_value=draft()), \
             mock.patch.object(article_events, "push", return_value={"ok": True, "notes": []}) as push, \
             mock.patch("webapp.misp_session.current_user_can_publish", return_value=False):
            response = self.post(f"/collection/extract/{DRAFT}/push", {"target": "x", "publish": True})
        self.assertEqual(response.status_code, 200)
        self.assertIs(push.call_args.args[3], False)

    def test_misp_refusing_a_change_of_the_push_is_said_in_the_dialog(self):
        """The dialog reads the answer as JSON; a refusal came back as an error page."""
        with mock.patch.object(article_events, "get_draft", return_value=draft()), \
             mock.patch.object(article_events, "push", side_effect=RuntimeError("tag: errors")), \
             self.assertLogs("webapp.routes.article_events", "ERROR"):
            response = self.post(f"/collection/extract/{DRAFT}/push", {"target": "x"})
        self.assertEqual(response.status_code, 502)
        self.assertIn("Push again", response.get_json()["error"])

    def test_what_the_push_has_to_say_waits_on_the_page_it_returns_to(self):
        """The dialog closes when the push is done, so a note such as a value
        on a warninglist goes with the page that opens next."""
        note = "On a warninglist there: 8.8.8.8 (List of known Google DNS)"
        with mock.patch.object(article_events, "get_draft", return_value=draft()), \
             mock.patch.object(article_events, "push", return_value={"ok": True, "notes": [note]}):
            self.post(f"/collection/extract/{DRAFT}/push", {"target": "x"})
        with self.client.session_transaction() as session:
            self.assertEqual(session["_flashes"], [("warning", note)])

    def test_one_extraction_job_per_article(self):
        with mock.patch.object(data_collection, "_find_source", return_value=SRC), \
             mock.patch.object(data_collection, "_is_collected", return_value=True), \
             mock.patch.object(routes.threading, "Thread") as thread:
            first = self.post("/collection/extract/start", {"uuid": SOURCE, "source": "scraper"}).get_json()
            again = self.post("/collection/extract/start", {"uuid": SOURCE, "source": "scraper"}).get_json()
        self.assertEqual(thread.call_count, 1)
        self.assertEqual(again["job_id"], first["job_id"])
        self.assertEqual(job_store.get_job(first["job_id"])["entity"], SOURCE)

    def test_an_event_not_on_data_collection_is_not_extracted(self):
        with mock.patch.object(data_collection, "_find_source", return_value=SRC), \
             mock.patch.object(data_collection, "_is_collected", return_value=False):
            response = self.post("/collection/extract/start", {"uuid": SOURCE, "source": "scraper"})
        self.assertEqual(response.status_code, 404)


class Job(unittest.TestCase):
    def setUp(self):
        self.enterContext(mock.patch.object(job_store, "_command", return_value=None))
        job_store._memory.clear()
        self.addCleanup(job_store._memory.clear)
        for patch in (mock.patch.object(routes, "log_pipeline_run_start", return_value=1),
                      mock.patch.object(routes, "log_pipeline_run_end"),
                      mock.patch.object(routes.audit, "record")):
            self.enterContext(patch)

    def test_a_failed_extraction_says_why_and_marks_its_step(self):
        job = job_store.create_job(article_events.JOB_ACTION, steps=[dict(s) for s in routes._STEPS])

        def fail(src, uuid, user, job_id):
            job_store.set_step(job_id, "read", "in_progress")
            raise article_events.ExtractionError("No report on this event has an article to extract.")

        with mock.patch.object(article_events, "extract", side_effect=fail):
            routes._run(job["id"], SRC, SOURCE, "a@b", False)
        done = job_store.get_job(job["id"])
        self.assertEqual((done["status"], done["error"]), ("failed", "No report on this event has an article to extract."))
        self.assertEqual(done["steps"][0]["state"], "failed")
        routes.audit.record.assert_not_called()

    def test_a_finished_extraction_opens_its_review(self):
        job = job_store.create_job(article_events.JOB_ACTION, steps=[dict(s) for s in routes._STEPS])
        with mock.patch.object(article_events, "extract", return_value=DRAFT):
            routes._run(job["id"], SRC, SOURCE, "a@b", False)
        done = job_store.get_job(job["id"])
        self.assertEqual(done["result"], {"uuid": DRAFT})
        self.assertEqual(routes.audit.record.call_args.args[:2], ("extract", "article-extraction"))


if __name__ == "__main__":
    unittest.main()
