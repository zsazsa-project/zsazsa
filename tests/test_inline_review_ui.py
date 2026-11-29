"""Browser checks for Approve & publish and Reject on the flash intel,
vulnerability advisory and daily briefing lists: they answer without reloading
the page, and the row moves to the lane of its new state.

Approving a draft closes its preview, floats the answer at the top of the page,
sets the row's badge, moves it to the approved lane, which was hidden while
empty, drops its tick box from the selection and greys out Edit and Delete.
The lane counts and the figures above the list follow. Rejecting the next one
moves it to the rejected lane, leaves its Edit and Delete, as the list shows a
rejected product, and counts it on "Delete rejected". The rejected lane is
closed, and opens and closes again from its head. An approval that fails
leaves the draft where it is, with the answer in its open preview.

The detection engineering request and threat actor profile lists approve the
same way. An approved request's card on the engineering board can be dragged
at once, and its row gets the preview button an approved request has.

The app is served with the products stubbed, so these need no MISP, but they
drive a real Chromium and are opt-in like the other browser checks:

    ZSAZSA_UI_TESTS=1 python -m unittest tests.test_inline_review_ui
"""

import os
import tempfile
import threading
import unittest
from datetime import date
from pathlib import Path

UI_TESTS = os.environ.get("ZSAZSA_UI_TESTS") == "1"
CHROME = os.environ.get("ZSAZSA_UI_CHROME") or None

FIRST, SECOND, THIRD = ("8261112b-619c-4ee0-9409-c898df74520c", "1b5e3c2a-7d44-4f0e-9a51-2c6d8e9f0a13",
                        "5d0c9e7b-3f21-4a8e-b6c4-0e1f2a3b4c5d")
# Path, list, parser, getter, publisher, rejecter, published state, delivery's module and name.
PRODUCTS = (
    ("/products/flash-intel", "list_fias", "_fia_ns", "get_fia", "publish_fia", "reject_fia", "approved",
     "flash_intel", "_start_flash_intel_delivery"),
    ("/products/vea", "list_veas", "_vea_ns", "get_vea", "publish_vea", "reject_vea", "approved",
     "vea", "_start_vea_delivery"),
    ("/briefing", "list_briefings", "_briefing_ns", "get_briefing", "publish_briefing", "reject_briefing",
     "published", "daily_briefing", "_start_briefing_delivery"),
)
# The lists without Reject: path, list, parser, getter, publisher, state field,
# draft and published state, delivery's module and name, preview id prefix.
APPROVE_ONLY = (
    ("/products/detection-eng", "list_ders", "_der_ns", "get_der", "publish_der", "review_state", "draft",
     "approved", "detection_eng", "_start_der_delivery", "der"),
    ("/products/threat-actor-profile", "list_threat_actor_profiles", "_tap_ns", "get_threat_actor_profile",
     "publish_threat_actor_profile", "status", "Draft", "Published", None, None, "tap"),
)


def _product(parser, uuid, field="review_state", state="draft"):
    from pymisp import MISPEvent

    from webapp import misp_store

    event = MISPEvent()
    event.uuid, event.id, event.date, event.info = uuid, "42", "2026-10-26", f"Example {uuid[:4]}"
    product = getattr(misp_store, parser)(event)
    product.audience = "SOC"
    setattr(product, field, state)
    return product


def _publish(uuid):
    if uuid == THIRD:
        raise RuntimeError("MISP unavailable")
    return True


@unittest.skipUnless(UI_TESTS, "set ZSAZSA_UI_TESTS=1 to run the browser checks")
class InlineReviewInTheBrowser(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from unittest import mock

        from playwright.sync_api import sync_playwright
        from werkzeug.serving import make_server

        import config
        from webapp import audit, collection_cache, create_app, job_store, misp_session, misp_store
        from webapp.routes import daily_briefing, detection_eng, flash_intel, vea

        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        routes = {"flash_intel": flash_intel, "vea": vea, "daily_briefing": daily_briefing,
                  "detection_eng": detection_eng}
        cls.products, cls.rejecters = {}, {}
        patchers = [mock.patch.object(config, "DB_FILE", str(Path(tmp.name) / "test.db"), create=True),
                    mock.patch.object(config, "LOG_FILE", str(Path(tmp.name) / "test.log"), create=True),
                    mock.patch.object(config, "MISP_SESSION_REDIRECT_TO_LOGIN", False),
                    mock.patch.object(config, "MISP_SESSION_COOKIE_NAME", "MISP-test", create=True),
                    mock.patch.object(collection_cache, "start_worker"),
                    mock.patch.object(job_store, "_command", return_value=None),
                    mock.patch.object(job_store, "by_entity", return_value={}),
                    mock.patch.object(audit, "record"),
                    mock.patch.object(misp_session, "current_user_can_publish", return_value=True)]
        for path, listing, parser, getter, publisher, rejecter, _published, module, delivery in PRODUCTS:
            products = {uuid: _product(parser, uuid) for uuid in (FIRST, SECOND, THIRD)}
            cls.products[path] = products
            cls.rejecters[path] = mock.Mock()
            patchers += [mock.patch.object(misp_store, listing, mock.Mock(side_effect=lambda *a, p=products, **k: list(p.values()))),
                         mock.patch.object(misp_store, getter, mock.Mock(side_effect=products.get)),
                         mock.patch.object(misp_store, publisher, mock.Mock(side_effect=_publish)),
                         mock.patch.object(misp_store, rejecter, cls.rejecters[path]),
                         mock.patch.object(routes[module], delivery)]
        for path, listing, parser, getter, publisher, field, draft, _published, module, delivery, _ in APPROVE_ONLY:
            products = {uuid: _product(parser, uuid, field, draft) for uuid in (FIRST, SECOND, THIRD)}
            cls.products[path] = products
            patchers += [mock.patch.object(misp_store, listing, mock.Mock(side_effect=lambda *a, p=products, **k: list(p.values()))),
                         mock.patch.object(misp_store, getter, mock.Mock(side_effect=products.get)),
                         mock.patch.object(misp_store, publisher, mock.Mock(side_effect=_publish))]
            if delivery:
                patchers.append(mock.patch.object(routes[module], delivery))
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

    def setUp(self):
        self.errors = []
        self.page = self.browser.new_page(viewport={"width": 1440, "height": 900})
        self.page.on("pageerror", lambda e: self.errors.append(str(e)))

    def tearDown(self):
        self.assertEqual(self.errors, [], "the page raised JavaScript errors")
        self.page.close()

    def floated(self, text):
        """The message floated at the top of the page that says ``text``."""
        message = self.page.locator("#flash-container .alert-flash", has_text=text)
        message.wait_for(state="visible")
        return message

    def lane(self, state):
        return self.page.locator(f'tbody[data-lane="{state}"]')

    def figure(self, state):
        return self.page.locator(f'[data-kpi="{state}"]').inner_text()

    def plain_preview_button(self, row):
        """Whether the row's preview button is a plain one, as a product that
        is no longer a draft has after a reload."""
        button = row.locator(".preview-toggle-btn")
        return (button.get_attribute("title") == "Preview" and "btn-outline-secondary" in button.get_attribute("class")
                # The engineering list's has none, which zsazsaSetPreview reads as the eye.
                and button.get_attribute("data-preview-icon") in ("fa-eye", None)
                and button.locator("i.fa-eye").count() == 1)

    def looks_published(self, row):
        """The row of a product approved in place, as the list shows it after a
        reload: Resend that can be clicked, the date published, a plain preview."""
        from webapp import misp_store

        self.assertEqual(row.locator("[data-until-published], template").count(), 0)
        self.assertEqual(row.locator("form .fa-paper-plane").count(), 1)
        self.assertTrue(row.locator("form button[type=submit]:has(.fa-paper-plane)").is_enabled(), "it can be resent")
        self.assertEqual(row.locator("form:has(.fa-paper-plane) input[name=csrf_token]").count(), 1)
        # A profile shows the date it stored, the others the date MISP published them.
        today = date.today().isoformat() if row.get_attribute("id").startswith("tap-") else misp_store.published_today()
        self.assertEqual(row.locator("[data-published]").inner_text(), today)
        self.assertTrue(self.plain_preview_button(row))

    def test_approve_and_reject_move_the_row_to_its_lane_without_reloading(self):
        for path, *_rest, published, _module, _delivery in PRODUCTS:
            with self.subTest(path):
                self.assertEqual(self.page.goto(self.base_url + path + "/", wait_until="load").status, 200)
                self.page.evaluate("window.notReloaded = true")
                first, second, third = (self.page.locator(f'[id$="-row-{u}"]') for u in (FIRST, SECOND, THIRD))
                preview = {u: self.page.locator(f'[id$="-preview-{u}"]') for u in (FIRST, SECOND, THIRD)}
                selection = self.page.locator("#selection-form .selection-count")
                self.assertTrue(self.lane(published).is_hidden(), "an empty lane is hidden")
                self.assertTrue(self.lane("rejected").is_hidden())
                self.assertEqual(self.figure("draft"), "3")

                first.locator(".row-select-cb").check()
                self.assertEqual(selection.inner_text(), "1")
                first.locator(".preview-toggle-btn").click()
                # A table in the text, as the Markdown of a preview can have: its
                # rows are not products in the lane counts.
                preview[FIRST].locator("td").first.evaluate(
                    "td => td.insertAdjacentHTML('beforeend', '<table><tr><td>a</td></tr><tr><td>b</td></tr></table>')")
                preview[FIRST].locator(".inline-approval-form button").click()
                self.floated("published")
                self.assertTrue(self.page.evaluate("window.notReloaded"), "the page was not reloaded")
                self.assertTrue(preview[FIRST].is_hidden(), "the preview is closed")
                self.assertEqual(first.evaluate("r => r.closest('tbody').dataset.lane"),
                                 published)
                self.assertEqual(preview[FIRST].evaluate("r => r.previousElementSibling.id"), first.get_attribute("id"),
                                 "the preview moved with its row")
                self.assertTrue(self.lane(published).is_visible())
                # The separator is between lanes shown, not above the first, which
                # an empty lane hidden in the page comes before on the alert list.
                border = "th => getComputedStyle(th).borderTopWidth"
                self.assertEqual(self.lane("draft").locator(".lane-head th").evaluate(border), "0px")
                self.assertEqual(self.lane(published).locator(".lane-head th").evaluate(border), "2px")
                self.assertTrue(self.lane(published).locator(".lane-count").inner_text().startswith("1 "))
                self.assertTrue(self.lane("draft").locator(".lane-count").inner_text().startswith("2 "))
                self.assertEqual((self.figure("draft"), self.figure(published)), ("2", "1"))
                self.assertEqual(first.locator(".status-steps ~ .badge").first.inner_text(), published)
                self.assertEqual(first.locator(".row-select-cb").count(), 0)
                self.assertFalse(self.page.locator("#selection-form").is_visible(), "nothing is ticked any more")
                self.assertEqual(first.locator('a[href$="/edit"], form[action$="/delete"]').count(), 0)
                self.assertEqual(first.locator(".btn-ghost .fa-pen").count(), 1)
                self.looks_published(first)
                self.assertEqual(preview[FIRST].locator(
                    ".inline-approval-form, .inline-rejection-form, .qa-review-btn").count(), 0)

                second.locator(".preview-toggle-btn").click()
                preview[SECOND].locator('[data-bs-toggle="dropdown"]').click()
                preview[SECOND].locator("textarea[name=reason]").fill("Out of scope")
                preview[SECOND].locator(".inline-rejection-form button[type=submit]").click()
                self.floated("rejected")
                self.assertTrue(self.page.evaluate("window.notReloaded"), "the page was not reloaded")
                self.assertTrue(preview[SECOND].is_hidden(), "the preview is closed")
                self.assertEqual(second.evaluate("r => r.closest('tbody').dataset.lane"), "rejected")
                self.assertEqual((self.figure("draft"), self.figure("rejected")), ("1", "1"))
                self.assertEqual(second.locator(".status-steps ~ .badge").first.inner_text(), "rejected")
                self.assertEqual(second.locator('a[href$="/edit"]').count(), 1, "a rejected product can be edited")
                self.assertEqual(second.locator('form[action$="/delete"]').get_attribute("data-submit-confirm")[-1], "?",
                                 "a rejected product is not drafted again, so Delete does not warn of it")
                self.assertEqual(second.locator("[data-until-published]").count(), 1, "nothing to resend")
                self.assertEqual(second.locator("[data-published]").inner_text(), "-")
                self.assertTrue(self.plain_preview_button(second))
                delete_rejected = self.page.locator(".delete-rejected-btn")
                self.assertEqual(delete_rejected.locator(".rejected-count").inner_text(), "1")
                self.assertTrue(delete_rejected.is_enabled())
                self.rejecters[path].assert_called_once_with(SECOND, reason="Out of scope")

                # The rejected lane is closed: its head is shown, the row is not
                # until the head is clicked, and the toggle closes it again.
                rejected_head = self.lane("rejected").locator(".lane-head")
                toggle = rejected_head.locator(".lane-toggle")
                self.assertTrue(rejected_head.is_visible())
                self.assertTrue(second.is_hidden(), "a rejected row is out of sight")
                rejected_head.locator(".lane-name").click()
                self.assertTrue(second.is_visible(), "the head opens the lane")
                self.assertEqual((toggle.get_attribute("aria-expanded"), toggle.inner_text().strip()), ("true", "Hide"))
                self.assertTrue(preview[SECOND].is_hidden(), "its preview stays closed")
                toggle.click()
                self.assertTrue(second.is_hidden())
                self.assertEqual((toggle.get_attribute("aria-expanded"), toggle.inner_text().strip()), ("false", "Show"))

                third.locator(".preview-toggle-btn").click()
                preview[THIRD].locator(".inline-approval-form button").click()
                answer = preview[THIRD].locator(".review-answer")
                answer.wait_for(state="visible")
                self.assertIn("MISP unavailable", answer.inner_text())
                self.assertTrue(preview[THIRD].is_visible(), "a failure leaves the preview open")
                self.assertEqual(third.evaluate("r => r.closest('tbody').dataset.lane"), "draft")
                self.assertEqual(preview[THIRD].locator(".inline-approval-form button").count(), 1)
                self.assertEqual(self.figure("draft"), "1")

    def test_approval_on_the_lists_without_reject_moves_the_row_to_its_lane(self):
        for path, *_, draft, published, _module, _delivery, prefix in APPROVE_ONLY:
            with self.subTest(path):
                self.assertEqual(self.page.goto(self.base_url + path + "/", wait_until="load").status, 200)
                self.page.evaluate("window.notReloaded = true")
                row = self.page.locator(f"#{prefix}-row-{FIRST}")
                preview = self.page.locator(f"#{prefix}-preview-{FIRST}")
                card = self.page.locator(f'.kanban-card[data-id="{FIRST}"]')
                self.assertTrue(self.lane(published).is_hidden(), "an empty lane is hidden")
                self.assertEqual(self.figure(draft), "3")
                if prefix == "der":
                    self.assertEqual(card.get_attribute("draggable"), "false")
                    self.assertEqual(row.locator(".preview-toggle-btn").count(), 0)
                    card.locator(".approval-open").click()
                else:
                    row.locator(".preview-toggle-btn").click()
                preview.locator(".inline-approval-form button").click()
                self.floated("published")
                self.assertTrue(self.page.evaluate("window.notReloaded"), "the page was not reloaded")
                self.assertTrue(preview.is_hidden(), "the preview is closed")
                self.assertEqual(row.evaluate("r => r.closest('tbody').dataset.lane"), published)
                self.assertEqual(preview.evaluate("r => r.previousElementSibling.id"), row.get_attribute("id"))
                self.assertTrue(self.lane(published).is_visible())
                self.assertEqual((self.figure(draft), self.figure(published)), ("2", "1"))
                self.assertEqual(row.locator(".status-steps ~ .badge").first.inner_text(), published)
                self.assertEqual(row.locator('a[href$="/edit"], form[action$="/delete"]').count(), 0)
                self.looks_published(row)
                if prefix == "der":
                    self.assertEqual(card.get_attribute("draggable"), "true", "the card can be dragged")
                    self.assertNotIn("locked", card.get_attribute("class"))
                    self.assertEqual(card.locator(".approval-open").count(), 0)
                    self.assertEqual(card.locator(".kanban-card-icon .fa-check-circle").count(), 1)
                    row.locator(".preview-toggle-btn").click()
                    self.assertTrue(preview.is_visible(), "the row's new preview button opens it")
                if prefix == "tap":
                    self.assertTrue(row.locator(f'a[href$="/{FIRST}/pdf"]').is_visible(), "the PDF can be downloaded")

                # One deleted while the list was open says so and stays where it is.
                gone = self.cls_products(path).pop(SECOND)
                try:
                    other = self.page.locator(f"#{prefix}-preview-{SECOND}")
                    if prefix == "der":
                        self.page.locator(f'.kanban-card[data-id="{SECOND}"] .approval-open').click()
                    else:
                        self.page.locator(f"#{prefix}-row-{SECOND} .preview-toggle-btn").click()
                    other.locator(".inline-approval-form button").click()
                    answer = other.locator(".review-answer")
                    answer.wait_for(state="visible")
                    self.assertIn("no longer there", answer.inner_text())
                    self.assertEqual(self.page.locator(f"#{prefix}-row-{SECOND}").evaluate(
                        "r => r.closest('tbody').dataset.lane"), draft)
                finally:
                    self.cls_products(path)[SECOND] = gone

    def cls_products(self, path):
        return type(self).products[path]


if __name__ == "__main__":
    unittest.main()
