"""Approve & publish and Reject on the flash intel, vulnerability advisory and
daily briefing lists, and Approve & publish on the detection engineering
request and threat actor profile lists, answer in place instead of reloading
the list.

The list's script sends them with X-Requested-With. The routes then answer
JSON: whether the action went through, the product's state after it, and the
messages a form post would have flashed, none of which are left to show on the
next page. A plain form post still flashes and redirects, which
test_product_review_actions holds. Only a draft's preview has the place the
answer goes. The rejected lane starts closed, unless the list is filtered to
it.

    python -m unittest tests.test_inline_review
"""

import tempfile
from datetime import date
import unittest
from contextlib import ExitStack
from pathlib import Path
from unittest import mock

from bs4 import BeautifulSoup
from pymisp import MISPEvent

import config
from webapp import audit, collection_cache, create_app, job_store, misp_session, misp_store
from webapp.routes import daily_briefing, detection_eng, flash_intel, threat_actor_profile, vea


UUID = "8261112b-619c-4ee0-9409-c898df74520c"
XHR = {"X-Requested-With": "XMLHttpRequest"}
FORM = {"csrf_token": "test-token", "return_to": "review"}
# Route module, path, list, parser, getter, publisher, rejecter, publish action,
# published state, delivery.
PRODUCTS = (
    (flash_intel, "/products/flash-intel", "list_fias", "_fia_ns", "get_fia", "publish_fia", "reject_fia",
     "approve", "approved", "_start_flash_intel_delivery"),
    (vea, "/products/vea", "list_veas", "_vea_ns", "get_vea", "publish_vea", "reject_vea",
     "approve", "approved", "_start_vea_delivery"),
    (daily_briefing, "/briefing", "list_briefings", "_briefing_ns", "get_briefing", "publish_briefing",
     "reject_briefing", "publish", "published", "_start_briefing_delivery"),
)


# The lists whose preview approves but has no Reject: route module, path, list,
# parser, getter, publisher, action, state field, draft and published state,
# delivery, the prefix of the preview's id, and the lanes of the list.
APPROVE_ONLY = (
    (detection_eng, "/products/detection-eng", "list_ders", "_der_ns", "get_der", "publish_der", "approve",
     "review_state", "draft", "approved", "_start_der_delivery", "der",
     ["pending-review", "draft", "approved", "rejected"]),
    (threat_actor_profile, "/products/threat-actor-profile", "list_threat_actor_profiles", "_tap_ns",
     "get_threat_actor_profile", "publish_threat_actor_profile", "publish", "status", "Draft", "Published", None,
     "tap", ["Draft", "Published"]),
)


def _product(parser, state="draft", field="review_state"):
    event = MISPEvent()
    event.uuid, event.id, event.date, event.info = UUID, "42", "2026-10-26", "Example product"
    product = getattr(misp_store, parser)(event)
    product.audience = "SOC"
    setattr(product, field, state)
    return product


class InlineReview(unittest.TestCase):
    def setUp(self):
        tmp = self.enterContext(tempfile.TemporaryDirectory())
        for patch in (
            mock.patch.object(config, "DB_FILE", str(Path(tmp) / "test.db")),
            mock.patch.object(config, "LOG_FILE", str(Path(tmp) / "test.log")),
            mock.patch.object(config, "MISP_SESSION_COOKIE_NAME", "MISP-test", create=True),
            mock.patch.object(config, "MISP_SESSION_REDIRECT_TO_LOGIN", False),
            mock.patch("webapp._setup_file_logging"),
            mock.patch.object(collection_cache, "start_worker"),
            mock.patch.object(job_store, "_command", return_value=None),
            mock.patch.object(job_store, "by_entity", return_value={}),
            mock.patch.object(audit, "record"),
        ):
            self.enterContext(patch)
        self.can_publish = self.enterContext(
            mock.patch.object(misp_session, "current_user_can_publish", return_value=True))
        self.app = create_app()
        self.app.testing = True
        self.client = self.app.test_client()
        with self.client.session_transaction() as session:
            session["_csrf_token"] = "test-token"

    def post(self, path, data=FORM):
        response = self.client.post(path, headers=XHR, data=data)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.mimetype, "application/json")
        with self.client.session_transaction() as session:
            self.assertNotIn("_flashes", session, "the messages are in the answer, not left for the next page")
        return response.get_json()

    def stub(self, stack, row, state="draft", published_in_misp=True, fails=False):
        """A product's MISP calls and delivery stubbed, and its route's base path."""
        module, path, _listing, parser, getter, publisher, rejecter, _action, _published, delivery = row
        stack.enter_context(mock.patch.object(misp_store, getter, return_value=_product(parser, state)))
        error = RuntimeError("MISP unavailable") if fails else None
        publish = stack.enter_context(mock.patch.object(
            misp_store, publisher, return_value=published_in_misp, side_effect=error))
        reject = stack.enter_context(mock.patch.object(misp_store, rejecter, side_effect=error))
        deliver = stack.enter_context(mock.patch.object(module, delivery))
        return f"{path}/{UUID}", publish, reject, deliver

    def test_an_approval_answers_with_the_published_state_and_the_messages(self):
        for row in PRODUCTS:
            action, published = row[7], row[8]
            with self.subTest(product=row[0].__name__), ExitStack() as stack:
                base, publish, _reject, deliver = self.stub(stack, row)
                answer = self.post(f"{base}/{action}")
                self.assertEqual((answer["ok"], answer["state"]), (True, published))
                self.assertEqual([m["category"] for m in answer["messages"]], ["success", "info"])
                self.assertEqual(answer["published"], misp_store.published_today(), "the date the list shows")
                self.assertIn("published", answer["messages"][0]["text"])
                publish.assert_called_once_with(UUID)
                deliver.assert_called_once()

    def test_an_approval_misp_did_not_publish_says_so(self):
        for row in PRODUCTS:
            action, published = row[7], row[8]
            with self.subTest(product=row[0].__name__), ExitStack() as stack:
                base, _publish, _reject, _deliver = self.stub(stack, row, published_in_misp=False)
                answer = self.post(f"{base}/{action}")
                self.assertEqual(answer["state"], published)
                self.assertIn({"category": "warning", "text": misp_store.MISP_NOT_PUBLISHED}, answer["messages"])
                self.assertEqual(answer["published"], "", "an event MISP did not publish has no date")

    def test_a_rejection_answers_with_the_rejected_state(self):
        for row in PRODUCTS:
            with self.subTest(product=row[0].__name__), ExitStack() as stack:
                base, publish, reject, deliver = self.stub(stack, row)
                answer = self.post(f"{base}/reject", {**FORM, "reason": "Not relevant"})
                self.assertEqual((answer["ok"], answer["state"]), (True, "rejected"))
                self.assertEqual([m["category"] for m in answer["messages"]], ["info"])
                reject.assert_called_once_with(UUID, reason="Not relevant")
                publish.assert_not_called()
                deliver.assert_not_called()

    def test_an_approval_without_the_publish_right_is_refused_in_the_answer(self):
        self.can_publish.return_value = False
        for row in PRODUCTS:
            with self.subTest(product=row[0].__name__), ExitStack() as stack:
                base, publish, _reject, deliver = self.stub(stack, row)
                answer = self.post(f"{base}/{row[7]}")
                self.assertEqual((answer["ok"], answer["state"]), (False, ""))
                self.assertEqual([m["category"] for m in answer["messages"]], ["warning"])
                publish.assert_not_called()
                deliver.assert_not_called()

    def test_a_published_product_is_neither_published_again_nor_rejected(self):
        for row in PRODUCTS:
            action, published = row[7], row[8]
            with self.subTest(product=row[0].__name__), ExitStack() as stack:
                base, publish, reject, deliver = self.stub(stack, row, state=published)
                for path in (f"{base}/{action}", f"{base}/reject"):
                    answer = self.post(path)
                    self.assertEqual((answer["ok"], answer["state"]), (False, ""), path)
                    self.assertEqual(answer["messages"][0]["category"], "warning")
                publish.assert_not_called()
                reject.assert_not_called()
                deliver.assert_not_called()

    def test_a_failure_in_misp_is_told_in_the_answer(self):
        for row in PRODUCTS:
            with self.subTest(product=row[0].__name__), ExitStack() as stack:
                base, _publish, _reject, deliver = self.stub(stack, row, fails=True)
                for path in (f"{base}/{row[7]}", f"{base}/reject"):
                    answer = self.post(path)
                    self.assertEqual((answer["ok"], answer["state"]), (False, ""), path)
                    self.assertIn("MISP unavailable", answer["messages"][0]["text"])
                deliver.assert_not_called()

    def test_a_failure_after_misp_changed_the_state_does_not_fail_the_action(self):
        """Published or rejected in MISP, the product is in its new state: the
        list moves it there. A delivery that did not start is said beside it,
        and an audit entry that could not be written is logged, as
        notify_jobs and feed_cache do."""
        for row in PRODUCTS:
            action, published = row[7], row[8]
            with self.subTest(product=row[0].__name__), ExitStack() as stack:
                base, _publish, _reject, deliver = self.stub(stack, row)
                deliver.side_effect = RuntimeError("Redis unavailable")
                with self.assertLogs(row[0].logger, level="ERROR"):
                    answer = self.post(f"{base}/{action}")
                self.assertEqual((answer["ok"], answer["state"]), (True, published))
                self.assertEqual([m["category"] for m in answer["messages"]], ["success", "warning"])
                self.assertIn("Redis unavailable", answer["messages"][1]["text"])
                self.assertIn("Resend", answer["messages"][1]["text"])

                deliver.reset_mock(side_effect=True)
                stack.enter_context(mock.patch.object(audit, "record", side_effect=RuntimeError("database is locked")))
                for path, state in ((f"{base}/{action}", published), (f"{base}/reject", "rejected")):
                    with self.assertLogs(audit.logger, level="ERROR"):
                        answer = self.post(path)
                    self.assertEqual((answer["ok"], answer["state"]), (True, state), path)
                    self.assertNotIn("warning", [m["category"] for m in answer["messages"]], path)
                deliver.assert_called_once()

        for module, path, _listing, parser, getter, publisher, action, field, draft, published, delivery, *_ in APPROVE_ONLY:
            with self.subTest(product=module.__name__), ExitStack() as stack:
                stack.enter_context(mock.patch.object(misp_store, getter, return_value=_product(parser, draft, field)))
                stack.enter_context(mock.patch.object(misp_store, publisher, return_value=True))
                if delivery:
                    stack.enter_context(mock.patch.object(module, delivery))
                stack.enter_context(mock.patch.object(audit, "record", side_effect=RuntimeError("database is locked")))
                with self.assertLogs(audit.logger, level="ERROR"):
                    answer = self.post(f"{path}/{UUID}/{action}")
                self.assertEqual((answer["ok"], answer["state"]), (True, published))
                self.assertEqual(answer["messages"][0]["category"], "success")

    def test_an_unknown_id_or_a_missing_token_is_refused_before_anything_happens(self):
        """The script tells a 404 from other errors: the product was deleted in
        the meantime. Without the CSRF token the answer is a 403, which it reads
        as an expired session."""
        for row in PRODUCTS:
            with self.subTest(product=row[0].__name__), ExitStack() as stack:
                base, publish, reject, deliver = self.stub(stack, row)
                stack.enter_context(mock.patch.object(misp_store, row[4], return_value=None))
                for path in (f"{base}/{row[7]}", f"{base}/reject"):
                    self.assertEqual(self.client.post(path, headers=XHR, data=FORM).status_code, 404, path)
                stack.enter_context(mock.patch.object(misp_store, row[4], return_value=_product(row[3])))
                for path in (f"{base}/{row[7]}", f"{base}/reject"):
                    self.assertEqual(self.client.post(path, headers=XHR, data={"return_to": "review"}).status_code,
                                     403, path)
                publish.assert_not_called()
                reject.assert_not_called()
                deliver.assert_not_called()

    def test_a_product_without_an_audience_and_a_rejected_briefing_are_not_published(self):
        for row in PRODUCTS:
            with self.subTest(product=row[0].__name__), ExitStack() as stack:
                base, publish, _reject, deliver = self.stub(stack, row)
                product = _product(row[3], "rejected" if row[0] is daily_briefing else "draft")
                product.audience = ""
                stack.enter_context(mock.patch.object(misp_store, row[4], return_value=product))
                answer = self.post(f"{base}/{row[7]}")
                self.assertEqual((answer["ok"], answer["state"]), (False, ""))
                self.assertEqual(answer["messages"][0]["category"], "warning")
                publish.assert_not_called()
                deliver.assert_not_called()

    def test_every_lane_is_in_the_page_and_an_empty_one_is_hidden(self):
        """So a row approved or rejected in place has a lane to move to."""
        lanes = {flash_intel: ["pending-review", "draft", "approved", "rejected"],
                 vea: ["pending-review", "draft", "approved", "rejected"],
                 daily_briefing: ["draft", "published", "rejected"]}
        for module, path, listing, parser, *_rest in PRODUCTS:
            with self.subTest(product=module.__name__), \
                 mock.patch.object(misp_store, listing, return_value=[_product(parser, "draft")]):
                page = BeautifulSoup(self.client.get(path + "/").data, "html.parser")
                bodies = page.select("tbody[data-lane]")
                self.assertEqual([b["data-lane"] for b in bodies], lanes[module])
                self.assertEqual([b["data-lane"] for b in bodies if not b.has_attr("hidden")], ["draft"])
                count = page.select_one('tbody[data-lane="draft"] .lane-count')
                self.assertTrue(count["data-one"] and count["data-many"])
                self.assertEqual(page.select_one('[data-kpi="draft"]').get_text(), "1")
                self.assertIsNotNone(page.select_one(".delete-rejected-btn .rejected-count"))

    def test_only_a_drafts_preview_has_a_place_for_the_answer(self):
        for module, path, listing, parser, *_rest, published, _delivery in PRODUCTS:
            for state in ("draft", published):
                with self.subTest(product=module.__name__, state=state), \
                     mock.patch.object(misp_store, listing, return_value=[_product(parser, state)]):
                    page = BeautifulSoup(self.client.get(path + "/").data, "html.parser")
                    preview = page.find(id=page.select_one(".preview-toggle-btn")["data-target"])
                    answer = preview.select_one(".review-answer")
                    if state == published:
                        self.assertIsNone(answer)
                        continue
                    self.assertTrue(answer.has_attr("hidden"))
                    self.assertEqual(answer["aria-live"], "polite")
                    self.assertIsNotNone(preview.select_one(".inline-approval-form"))
                    self.assertIsNotNone(preview.select_one(".inline-rejection-form"))
                    self.assertTrue(any("X-Requested-With" in s.get_text() for s in page.select("script")))


    def test_the_rejected_lane_is_closed_unless_the_list_is_filtered_to_it(self):
        for _module, path, listing, parser, *_ in PRODUCTS:
            with self.subTest(path), \
                 mock.patch.object(misp_store, listing, return_value=[_product(parser, "rejected")]):
                for query, closed in (("", True), ("?state=rejected", False)):
                    page = BeautifulSoup(self.client.get(f"{path}/{query}").data, "html.parser")
                    lane = page.select_one('tbody[data-lane="rejected"]')
                    self.assertEqual("lane-closed" in lane.get("class", []), closed, query)
                    toggle = lane.select_one(".lane-head .lane-toggle")
                    self.assertEqual(toggle["aria-expanded"], "false" if closed else "true")
                    self.assertEqual(toggle.get_text(strip=True), "Show" if closed else "Hide")
                    self.assertIsNotNone(lane.find(id=lambda i: i and i.endswith(f"-row-{UUID}")))
                self.assertEqual(len(page.select(".lane-toggle")), 1, "only the rejected lane closes")

    def test_an_approval_on_a_list_without_reject_answers_with_its_state(self):
        for module, path, _listing, parser, getter, publisher, action, field, draft, published, delivery, *_ in APPROVE_ONLY:
            with self.subTest(product=module.__name__), ExitStack() as stack:
                stack.enter_context(mock.patch.object(misp_store, getter, return_value=_product(parser, draft, field)))
                publish = stack.enter_context(mock.patch.object(misp_store, publisher, return_value=True))
                deliver = stack.enter_context(mock.patch.object(module, delivery)) if delivery else None
                answer = self.post(f"{path}/{UUID}/{action}")
                self.assertEqual((answer["ok"], answer["state"]), (True, published))
                self.assertEqual(answer["messages"][0]["category"], "success")
                # A profile shows the date it stored, the others the date MISP published them.
                today = date.today() if module is threat_actor_profile else misp_store.published_today()
                self.assertEqual(answer["published"], str(today))
                publish.assert_called_once_with(UUID)
                if deliver:
                    deliver.assert_called_once()

                self.can_publish.return_value = False
                publish.reset_mock()
                answer = self.post(f"{path}/{UUID}/{action}")
                self.can_publish.return_value = True
                self.assertEqual((answer["ok"], answer["state"]), (False, ""))
                publish.assert_not_called()

    def test_a_list_without_reject_has_every_lane_and_a_place_for_the_answer(self):
        for module, path, listing, parser, *_, field, draft, _published, _delivery, prefix, lanes in APPROVE_ONLY:
            with self.subTest(product=module.__name__), \
                 mock.patch.object(misp_store, listing, return_value=[_product(parser, draft, field)]):
                page = BeautifulSoup(self.client.get(path + "/").data, "html.parser")
                bodies = page.select("tbody[data-lane]")
                self.assertEqual([b["data-lane"] for b in bodies], lanes)
                self.assertEqual([b["data-lane"] for b in bodies if not b.has_attr("hidden")], [draft])
                self.assertEqual(page.select_one(f'[data-kpi="{draft}"]').get_text(), "1")
                self.assertIsNotNone(page.find(id=f"{prefix}-row-{UUID}"))
                preview = page.find(id=f"{prefix}-preview-{UUID}")
                self.assertTrue(preview.select_one(".review-answer").has_attr("hidden"))
                self.assertIsNotNone(preview.select_one(".inline-approval-form"))
                self.assertTrue(any("X-Requested-With" in s.get_text() for s in page.select("script")))

    def test_a_draft_row_has_resend_ready_for_when_it_is_approved_in_place(self):
        """The row of a draft has Resend greyed out, with the form in a template
        the list's script puts in its place once the product is approved, and
        its Published cell marked for the date. A published row has the form."""
        lists = [(path, listing, parser, "review_state", draft, published, prefix)
                 for (_m, path, listing, parser, *_r, published, _d), (draft, prefix)
                 in zip(PRODUCTS, (("pending-review", "fia"), ("pending-review", "vea"), ("draft", "briefing")))]
        lists += [(path, listing, parser, field, draft, published, prefix)
                  for _m, path, listing, parser, _g, _p, _a, field, draft, published, _d, prefix, _l in APPROVE_ONLY]
        for path, listing, parser, field, draft, published, prefix in lists:
            def row(state):
                with mock.patch.object(misp_store, listing, return_value=[_product(parser, state, field)]):
                    page = BeautifulSoup(self.client.get(path + "/").data, "html.parser")
                return page.find(id=f"{prefix}-row-{UUID}")

            def ready(row):
                """The template with Resend; a profile has one with its PDF too.
                As in a browser, a selector does not reach into it from outside."""
                return next(t for t in row.select("template.when-published") if t.select_one(".fa-paper-plane"))

            with self.subTest(path):
                self.can_publish.return_value = True
                waiting = row(draft)
                self.assertIsNotNone(waiting.select_one("td[data-published]"))
                self.assertIsNotNone(waiting.select_one("[data-until-published].btn-ghost .fa-paper-plane"))
                resend = ready(waiting).select_one("form")
                # base.html gives a token only to the forms in the page when it loads.
                self.assertEqual(resend.select_one('input[name="csrf_token"]')["value"], "test-token")
                self.assertIsNotNone(resend.select_one("button[type=submit]:not([disabled]) .fa-paper-plane"))
                self.assertIsNone(row(published).select_one("template, [data-until-published]"))
                self.assertEqual(row(published).select_one("form .fa-paper-plane").find_parent("form")["action"],
                                 resend["action"])

                # The resend route refuses one without the publish right, so the list does too.
                self.can_publish.return_value = False
                for controls in (ready(row(draft)), row(published)):
                    self.assertIsNone(controls.select_one("form .fa-paper-plane"))
                    self.assertIsNotNone(controls.select_one("button[disabled] .fa-paper-plane"))

        # A profile's PDF is greyed out until it is published, and ready the same way.
        with mock.patch.object(misp_store, "list_threat_actor_profiles",
                               return_value=[_product("_tap_ns", "Draft", "status")]):
            page = BeautifulSoup(self.client.get("/products/threat-actor-profile/").data, "html.parser")
        draft = page.find(id=f"tap-row-{UUID}")
        self.assertIsNotNone(draft.select_one("[data-until-published] .fa-file-pdf"))
        self.assertIsNotNone(draft.select_one("template.when-published").select_one(f'a[href$="/{UUID}/pdf"]'))

if __name__ == "__main__":
    unittest.main()
