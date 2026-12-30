"""Text from MISP, from a model or from another user must stay text on the page.

GHSA-2hmh-2qrq-872r and GHSA-4rw2-wpj5-m23p. Event titles, galaxy and CTI tags,
tag colours, organisation names, overlap reasons, threat actor types and names
someone saved reached the page as markup: through innerHTML, and through inline
onsubmit handlers that a quote in the name could break out of. Each one ran
script in the session of whoever opened the page or clicked the button. The
check on saving an organisation filter is in test_config_form.

An email channel or Flowintel instance added on the Notifications tab of the
settings showed the name, address and URL just typed through innerHTML too,
until the page was loaded again.

RenderedPages and BriefingDate run offline with the rest of the suite.
HostileTextInTheBrowser drives a real Chromium against the webapp, with every
MISP call mocked and every outbound request blocked, so it is opt-in like the
other browser checks:

    python -m unittest tests.test_xss_sinks
    ZSAZSA_UI_TESTS=1 python -m unittest tests.test_xss_sinks
"""

import os
import re
import tempfile
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import requests
from bs4 import BeautifulSoup
from flask import Flask

import config as _config

UI_TESTS = os.environ.get("ZSAZSA_UI_TESTS") == "1"
CHROME = os.environ.get("ZSAZSA_UI_CHROME") or None

EVENT_UUID = "11111111-2222-3333-4444-555555555555"
BRIEFING_UUID = "b" * 36

# Each payload sets window.__xss when it runs, so the browser checks can tell.
MARKUP = '<img src=x onerror="window.__xss=1">'
EVENT_ORG = '<svg onload="window.__xss=1">'
ORG_FILTER = "<img/src=x/onerror=window.__xss=1>"
SOURCE_NAME = "x onmouseover=window.__xss=1 y"
BREAKOUT = "x');window.__xss=1;('"
# The badge drops quotes from the value, so this one does without them.
CTI_TAG = "cti-evaluation:x=<img src=x onerror=window.__xss=1>"
TAG_COLOUR = '#fff"><img src=x onerror="window.__xss=1">'

BOOTSTRAP_STAND_IN = """
class Component {
  static getInstance() { return null; }
  static getOrCreateInstance() { return new this(); }
  show() {} hide() {} toggle() {} close() {} dispose() {}
}
window.bootstrap = {Alert: Component, Collapse: Component, Dropdown: Component, Modal: Component,
                    Offcanvas: Component, Popover: Component, Tooltip: Component};
"""


def _story(n, source_url=""):
    return SimpleNamespace(title=f"Story {n}", content=f"Text {n}", source_event_uuid=EVENT_UUID,
                           source_id="scraper", source_url=source_url, drafted_by="", threat_actor_types=[])


def _offline_patches(tmp):
    """Everything the pages ask MISP for, answered with hostile data. The
    organisation filter and the briefing date are stored as an install from
    before the save checks would hold them."""
    def no_network(*args, **kwargs):
        raise requests.ConnectionError("tests run offline")

    event = {"uuid": EVENT_UUID, "info": MARKUP, "orgc": EVENT_ORG,
             "date": "2026-10-01", "source_id": "scraper", "source_label": "Scraper"}
    source = SimpleNamespace(uuid="66666666-7777-8888-9999-000000000000",
                             name=SOURCE_NAME, enabled=True)
    stakeholder = SimpleNamespace(id="sh-1", uuid="sh-1", name=BREAKOUT, organization="", email="",
                                  tlp_clearance="amber", influence=5, interest=5, role="SOC",
                                  stakeholder_type="Internal", products=[])
    feed = SimpleNamespace(uuid="f" * 36, id="f" * 36, feed_id="FEED-001", name=BREAKOUT,
                           tlp="clear", audience="", review_state="draft", cache_interval="")
    briefing = SimpleNamespace(
        uuid=BRIEFING_UUID, date=BREAKOUT, title="Daily briefing", author="", tlp="amber",
        escalations="", notes="", detection_rules="", summary="", summary_stale=False,
        review_state="draft", story_count=2, creator="", approved_by="", created_at="",
        stories=[_story(1), _story(2, source_url="javascript:alert(1)")], geographic_scope=[], sectors=[], threat_actors=[],
        mitre_attack_techniques=[], threat_types=[], technology=[], vendor=[], incident=[],
        campaign=[])
    organisation = SimpleNamespace(uuid="o" * 36, name=BREAKOUT, sector="", country="", added_at="")
    server = {"id": "partner", "label": "Partner", "url": "https://misp.partner.example",
              "api_key": "k", "org_filter_type": "include",
              "org_filter": f"{ORG_FILTER} 55f6ea5e-2c60-40e5-964f-47a8950d210f"}
    collected = {"uuid": EVENT_UUID, "source_id": "scraper", "info": "Collected event",
                 "tags": [], "orgc": "CIRCL", "date": "2026-10-01", "source_report_count": 1}
    misp = mock.Mock()
    misp.get_organisation.return_value = SimpleNamespace(name=MARKUP)

    empty = ("galaxy_geography", "galaxy_sectors", "galaxy_threat_actors",
             "galaxy_mitre_attack_patterns", "list_selectable_pirs", "list_pirs", "list_girs",
             "pirs_for_stakeholder", "pirs_distributed_to_stakeholder",
             "girs_for_stakeholder", "girs_distributed_to_stakeholder",
             "products_for_stakeholder")
    store = {name: mock.Mock(return_value=[]) for name in empty}
    store.update(
        fetch_source_events=mock.Mock(return_value=[event]),
        list_collection_sources=mock.Mock(return_value=[source]),
        list_stakeholders=mock.Mock(return_value=[stakeholder]),
        get_stakeholder=mock.Mock(return_value=stakeholder),
        records_owned_by_stakeholders=mock.Mock(return_value={}),
        list_indicator_feeds=mock.Mock(return_value=[feed]),
        list_briefings=mock.Mock(return_value=[briefing]),
        get_briefing=mock.Mock(return_value=briefing),
        delete_stakeholder=mock.Mock(),
        delete_collection_source=mock.Mock(),
    )
    from webapp import audit, collection_cache, job_store, misp_session, misp_store, org_store, sso_users
    return [
        mock.patch.object(misp_session, "refuse_unless_site_admin", return_value=None),
        mock.patch("requests.adapters.HTTPAdapter.send", no_network),
        mock.patch("pymisp.PyMISP", return_value=misp),
        mock.patch.object(_config, "MISP_SESSION_REDIRECT_TO_LOGIN", False),
        mock.patch.object(_config, "MISP_SERVERS", [server]),
        mock.patch.object(_config, "THREAT_ACTOR_TYPES", [{"name": MARKUP, "description": ""}]),
        mock.patch.object(audit, "record"),
        mock.patch.multiple(misp_store, **store),
        mock.patch.object(org_store, "list_organisations", return_value=[organisation]),
        mock.patch.object(sso_users, "organisation_uuids_in_use", return_value=set()),
        mock.patch.object(collection_cache, "get_events", return_value=[collected]),
        mock.patch.object(collection_cache, "get_source_status", return_value={}),
        mock.patch.object(collection_cache, "interval_s", return_value=300),
        # This install's own database, log, job Redis and cache worker stay out of it.
        mock.patch.object(_config, "DB_FILE", str(Path(tmp) / "test.db"), create=True),
        mock.patch.object(_config, "LOG_FILE", str(Path(tmp) / "test.log"), create=True),
        mock.patch.object(collection_cache, "start_worker"),
        mock.patch.object(job_store, "_command", return_value=None),
    ]


def _start(testcase_cls):
    tmp = tempfile.TemporaryDirectory()
    testcase_cls.addClassCleanup(tmp.cleanup)
    for patcher in _offline_patches(tmp.name):
        patcher.start()
        testcase_cls.addClassCleanup(patcher.stop)


class RenderedPages(unittest.TestCase):
    """What the server sends, before any script on the page has run."""

    @classmethod
    def setUpClass(cls):
        _start(cls)
        from webapp import create_app
        cls.client = create_app().test_client()

    def test_no_template_puts_data_in_an_inline_handler(self):
        """The browser decodes &#39; back into a quote before an inline handler
        runs, so autoescaping cannot keep a value inside its JavaScript string."""
        handler = re.compile(r"""(?<![\w-])on[a-z]+=("[^"]*|'[^']*)\{\{""")
        for path in Path("webapp/templates").rglob("*.html"):
            for match in handler.finditer(path.read_text()):
                self.fail(f"{path}: {match.group(0)}")

    def test_a_story_links_only_to_a_web_address(self):
        """A story's source link comes from the event it was drafted from."""
        for url in ("/briefing/", f"/briefing/{BRIEFING_UUID}"):
            with self.subTest(url=url):
                page = BeautifulSoup(self.client.get(url).data, "html.parser")
                self.assertEqual(page.select("a[href^='javascript:']"), [])

    def test_a_manual_entry_links_only_to_a_web_address(self):
        """A reference is free text on the form and any MISP user can add a
        url attribute, and the page linked whatever it was."""
        hostile = "javascript://x%0Aalert(document.domain)"
        entry = {"uuid": EVENT_UUID, "id": "1", "info": "Entry", "date": "2026-12-01", "tags": [],
                 "source_provider": "", "reports": [],
                 "attributes": [{"uuid": "a1", "type": "link", "category": "External analysis",
                                 "value": hostile, "comment": ""},
                                {"uuid": "a2", "type": "url", "category": "External analysis",
                                 "value": "https://vendor.example/advisory", "comment": ""}]}
        from webapp import collection_cache, misp_store
        with mock.patch.object(misp_store, "get_manual_collection_event", return_value=entry), \
             mock.patch.object(collection_cache, "get_events_by_uuids", return_value=[]):
            page = BeautifulSoup(self.client.get(f"/collection/manual/{EVENT_UUID}").data, "html.parser")
        self.assertIn(hostile, page.get_text())
        self.assertEqual([a["href"] for a in page.select("a[target=_blank]") if "vendor.example" in a["href"]
                          or a["href"].startswith("javascript")], ["https://vendor.example/advisory"])

    def test_names_stay_inside_their_confirmation(self):
        for url, message in (
            ("/config/sources/", f"Delete source {SOURCE_NAME}?"),
            ("/stakeholders/", f"Delete {BREAKOUT}?"),
            ("/stakeholders/sh-1", f"Delete {BREAKOUT}?"),
            ("/products/indicator-feed/", f"Delete FEED-001 ({BREAKOUT})? This cannot be undone."),
            ("/briefing/", f"Delete briefing {BREAKOUT}? The analyser may draft it again from its source events. "
                           "Reject it to keep the story out."),
            ("/community/organisations", f"Sync local details for {BREAKOUT} from MISP?"),
            ("/community/organisations", f"Remove organisation {BREAKOUT}?"),
        ):
            with self.subTest(url=url, message=message):
                resp = self.client.get(url)
                self.assertEqual(resp.status_code, 200)
                page = BeautifulSoup(resp.data, "html.parser")
                forms = [f for f in page.select("form[data-submit-confirm]")
                         if f["data-submit-confirm"] == message]
                self.assertEqual(len(forms), 1)
                self.assertEqual([k for k in forms[0].attrs if k.startswith("on")], [])

    def test_the_wizards_ask_for_event_details_under_the_prefix(self):
        """Behind a path prefix the lookup went to the host's root and every
        source event showed as not found."""
        for path in ("webapp/templates/flash_intel/wizard.html", "webapp/templates/vea/wizard.html"):
            self.assertNotRegex(Path(path).read_text(), r"""(?<!SCRIPT_ROOT \+ )['"]/products/[\w-]+/source-event-meta""")

    def test_the_wizards_set_event_details_as_text(self):
        """The event title, creator organisation and date come straight from MISP."""
        for path, func in (("webapp/templates/flash_intel/wizard.html", "renderUuidMeta"),
                           ("webapp/templates/vea/wizard.html", "renderVeaUuidMeta")):
            source = Path(path).read_text()
            body = re.search(r"function %s\(.*?\n  \}\n" % func, source, re.S).group(0)
            self.assertNotIn("innerHTML", body, path)


class AddedSettingsRows(unittest.TestCase):
    def test_what_was_typed_goes_in_as_text(self):
        source = Path("webapp/templates/config_page.html").read_text()
        for typed in ("name", "recipient", "url"):
            with self.subTest(typed=typed):
                self.assertNotIn("${%s}" % typed, source)


class AlsoSeen(unittest.TestCase):
    """The events the analyser left out over a briefing's cap: their title and
    link come from a scraped article."""

    @classmethod
    def setUpClass(cls):
        _start(cls)
        from webapp import create_app, misp_store
        cls.misp_store = misp_store
        cls.client = create_app().test_client()

    def test_a_title_is_text_and_only_a_web_link_is_a_link(self):
        briefing = self.misp_store.get_briefing.return_value
        seen = [{"title": MARKUP, "source_url": "javascript:alert(1)", "source_event_uuid": EVENT_UUID,
                 "source_id": "scraper"}]
        with mock.patch.object(briefing, "also_seen", seen, create=True), \
             mock.patch.multiple(self.misp_store, list_product_feedback=mock.Mock(return_value=[]),
                                 stakeholders_cleared_for=mock.Mock(return_value=[]),
                                 stakeholders_blocked_by_tlp=mock.Mock(return_value=[]),
                                 briefing_combined_scope_summary=mock.Mock(return_value=[])):
            reply = self.client.get(f"/briefing/{BRIEFING_UUID}")
        self.assertEqual(reply.status_code, 200)
        page = BeautifulSoup(reply.data, "html.parser")
        card = next(c for c in page.select(".card") if "Also seen" in c.get_text())
        self.assertIn(MARKUP, card.get_text())
        self.assertEqual(card.select("script"), [])
        self.assertEqual([a["href"] for a in card.select("a")], [])
        self.assertEqual([i["value"] for i in card.select('input[name="selected_events"]')],
                         [f"{EVENT_UUID}|scraper"])


class RemoteImages(unittest.TestCase):
    """An image in an article or a model's text was fetched by every analyst
    who opened the page and every stakeholder who opened the mail, which told
    whoever wrote it who read it and when."""

    TEXT = "Seen ![x](http://10.0.0.1/a.png) in the wild."

    def test_the_page_renders_no_image(self):
        from webapp import utils
        for rendered in (utils.md_to_html(self.TEXT), utils.md_to_html_inline(self.TEXT)):
            self.assertNotIn("<img", rendered)
            self.assertIn("in the wild", rendered)

    def test_nor_does_the_mail(self):
        from notifier import product_email
        self.assertNotIn('<img src="http://10.0.0.1', product_email.markdown_html(self.TEXT, "Briefing"))

    def test_the_browser_renderer_drops_them_too(self):
        script = (Path(__file__).resolve().parent.parent / "webapp/templates/_markdown_js.html").read_text()
        self.assertEqual(script.count("DOMPurify.sanitize("), script.count("FORBID_TAGS: ['img']"))


class BriefingDate(unittest.TestCase):
    """The date is shown back in page markup, so only a real date is kept."""

    def test_only_a_date_is_kept(self):
        from webapp.routes.daily_briefing import _form_date
        self.assertEqual(_form_date({"date": " 2026-10-07 "}, "fallback"), "2026-10-07")
        self.assertEqual(_form_date({"date": BREAKOUT}, "fallback"), "fallback")
        self.assertEqual(_form_date({}, "fallback"), "fallback")

    def test_an_edit_keeps_the_stored_date_over_anything_else(self):
        from webapp.routes import daily_briefing as briefing_routes
        app = Flask(__name__)
        app.secret_key = "test"
        app.register_blueprint(briefing_routes.bp)
        briefing = SimpleNamespace(date="2026-09-25", title="", author="", tlp="amber",
                                   review_state="draft")
        with mock.patch.object(briefing_routes.misp_store, "get_briefing", return_value=briefing), \
             mock.patch.object(briefing_routes.misp_store, "update_briefing") as update, \
             mock.patch.object(briefing_routes.job_store, "_command", return_value=None), \
             mock.patch.object(briefing_routes.audit, "record"):
            app.test_client().post(f"/briefing/{BRIEFING_UUID}/edit", data={"date": BREAKOUT})
        self.assertEqual(update.call_args.args[1]["date"], "2026-09-25")


@unittest.skipUnless(UI_TESTS, "set ZSAZSA_UI_TESTS=1 to run the browser checks")
class HostileTextInTheBrowser(unittest.TestCase):
    """The pages as an analyst would open them, with the hostile data loaded."""

    @classmethod
    def setUpClass(cls):
        from playwright.sync_api import sync_playwright
        from werkzeug.serving import make_server

        _start(cls)
        from webapp import create_app, misp_store
        cls.store = misp_store

        cls._server = make_server("127.0.0.1", 0, create_app(), threaded=True)
        cls.base_url = f"http://127.0.0.1:{cls._server.server_port}"
        threading.Thread(target=cls._server.serve_forever, daemon=True).start()

        cls._playwright = sync_playwright().start()
        cls.browser = cls._playwright.chromium.launch(executable_path=CHROME)

    @classmethod
    def tearDownClass(cls):
        cls.browser.close()
        cls._playwright.stop()
        cls._server.shutdown()

    def setUp(self):
        self.dialogs = []
        self.answer = False
        self.page = self.browser.new_page()
        # Nothing leaves the machine. Bootstrap comes from a CDN, and some pages
        # stop at their first line without it, so they get a stand-in that does
        # nothing.
        self.page.route("**/*", lambda route: route.continue_()
                        if route.request.url.startswith(self.base_url) else route.abort())
        self.page.add_init_script(BOOTSTRAP_STAND_IN)
        self.page.on("dialog", self.on_dialog)
        self.store.delete_stakeholder.reset_mock()
        self.store.delete_collection_source.reset_mock()

    def tearDown(self):
        self.page.close()

    def on_dialog(self, dialog):
        self.dialogs.append(dialog.message)
        if self.answer:
            dialog.accept()
        else:
            dialog.dismiss()

    def open(self, path):
        self.page.goto(self.base_url + path, wait_until="networkidle")

    def reply(self, path, body):
        """Answer a request to the webapp with this JSON instead of the webapp."""
        self.page.route(self.base_url + path, lambda route: route.fulfill(json=body))

    def finished_job(self, job_id, result):
        self.reply(f"/pipeline/run/{job_id}",
                   {"ok": True, "job": {"status": "completed", "result": result}})

    def assert_nothing_ran(self):
        # Give any onerror a moment to fire on the broken image.
        self.page.wait_for_timeout(300)
        self.assertIsNone(self.page.evaluate("window.__xss"))

    def assert_shown_as_text(self, locator, text):
        locator.get_by_text(text).first.wait_for()
        self.assert_nothing_ran()
        self.assertEqual(locator.locator("img, svg").count(), 0)

    def check_wizard(self, path, box):
        self.open(f"{path}?source={EVENT_UUID}|scraper")
        meta = self.page.locator(box).first
        self.assert_shown_as_text(meta, MARKUP)
        self.assertIn(EVENT_ORG, meta.inner_text())

    def test_fia_wizard_shows_the_event_title_as_text(self):
        self.check_wizard("/products/flash-intel/new", ".uuid-meta")

    def test_flash_templates_only_fill_untouched_fields_as_text(self):
        from webapp.routes import flash_intel

        hostile = "</script>" + MARKUP + " [[title]]"
        templates = [
            {"name": MARKUP, "fields": {"summary": hostile, "action_required": "Replace",
                                        "actions_immediate": "Reset", "tlp": "red"}},
            {"name": "Second", "fields": {"summary": "Replace", "actions_near_term": "Review", "tlp": "clear"}},
        ]
        with mock.patch.object(flash_intel, "flash_intel_templates", return_value=templates):
            self.open("/products/flash-intel/new")
        page = self.page
        page.fill('[name="action_required"]', "Keep this")
        page.fill('[name="actions_immediate"]', "Deleted")
        page.fill('[name="actions_immediate"]', "")
        page.select_option("#starter-template", "1")
        page.click("#apply-template")
        self.assertIn("Enter a title", page.inner_text("#template-status"))
        self.assertEqual(page.input_value('[name="summary"]'), "")
        page.fill('[name="title"]', "$& [[title]]")
        page.click("#apply-template")
        page.select_option("#starter-template", "2")
        page.click("#apply-template")
        self.assertEqual(page.input_value('[name="summary"]'), hostile.replace("[[title]]", "$& [[title]]"))
        self.assertEqual(page.input_value('[name="action_required"]'), "Keep this")
        self.assertEqual(page.input_value('[name="actions_immediate"]'), "")
        self.assertEqual(page.input_value('[name="actions_near_term"]'), "Review")
        self.assertEqual(page.input_value('[name="tlp"]:checked'), "red")
        self.assert_nothing_ran()

    def test_adding_a_source_raises_the_alert_tlp_and_removing_it_does_not_lower_it(self):
        self.open("/products/flash-intel/new")
        self.reply("/products/flash-intel/source-event-meta?*", {"ok": True, "tlp": "red"})
        page = self.page
        page.click("#uuid-add")
        page.fill(".source-uuid-input", EVENT_UUID)
        page.locator(".source-uuid-input").blur()
        page.locator('#source-tlp').get_by_text("TLP:RED").wait_for(timeout=5000)
        self.assertTrue(page.is_disabled('[name="tlp"][value="amber"]'))
        page.click(".uuid-remove")
        self.assertFalse(page.is_disabled('[name="tlp"][value="amber"]'))
        self.assertEqual(page.input_value('[name="tlp"]:checked'), "red")

    def test_flash_example_survives_a_failed_save_without_refilling_a_cleared_field(self):
        self.open("/products/flash-intel/new")
        page = self.page
        page.fill("#fia-title", "Synthetic alert")
        page.check('[name="audience"][value="SOC"]')
        page.select_option("#starter-template", label="Credential leak")
        page.click("#apply-template")
        self.assertIn("Identify potentially affected accounts.", page.input_value("#actions_immediate"))
        page.fill("#actions_immediate", "")
        page.fill('[name="summary"]', "Analyst assessment")
        with mock.patch.object(self.store, "create_fia", side_effect=ValueError("Test failure")):
            page.click("#btn-fia-save")
            page.get_by_text("Could not create FIA: Test failure").first.wait_for(timeout=5000)
        page.select_option("#starter-template", label="Credential leak")
        page.click("#apply-template")
        self.assertEqual(page.input_value("#actions_immediate"), "")
        self.assertEqual(page.input_value('[name="summary"]'), "Analyst assessment")

    def test_vea_wizard_shows_the_event_title_as_text(self):
        self.check_wizard("/products/vea/new", ".vea-uuid-meta")

    def test_org_filter_and_org_names_are_shown_as_text(self):
        self.open("/config/sources/")
        labels = self.page.locator(".org-uuid-labels").first
        self.assert_shown_as_text(labels, MARKUP)
        self.assertIn(ORG_FILTER, labels.inner_text())

    def test_a_query_of_the_web_search_is_shown_as_text(self):
        # A PIR question comes from MISP. The modal stays shut under the
        # Bootstrap stand-in, so its rows are read without being shown.
        self.reply("/config/sources/web-search/queries",
                   {"queries": [{"origin": "PIR-001", "text": MARKUP}], "error": None})
        self.open("/config/sources/")
        self.page.locator("#web-search-queries-btn").click()
        cell = self.page.locator("#web-search-queries-table tbody td").nth(1)
        cell.wait_for(state="attached")
        self.assert_nothing_ran()
        self.assertEqual(cell.text_content(), MARKUP)
        self.assertEqual(self.page.locator("#web-search-queries-table img").count(), 0)

    def test_a_site_the_scraper_could_not_fetch_is_text_and_leave_out_adds_it(self):
        self.reply("/config/sources/web-search/unfetched",
                   {"sites": [{"site": MARKUP, "n": 1, "status": "403"}], "days": 30, "error": None})
        self.open("/config/sources/")
        self.page.locator("#web-search-unfetched-btn").click()
        listed = self.page.locator("#web-search-unfetched")
        self.assert_shown_as_text(listed, MARKUP)
        listed.get_by_role("button", name="Leave out").click()
        self.assertIn(MARKUP, self.page.locator("#web-search-blocked").input_value().split("\n"))

    def test_the_outcome_of_a_web_search_run_is_shown_as_text(self):
        self.reply("/config/sources/web-search/run", {"ok": True, "job_id": "job-ws"})
        self.finished_job("job-ws", {"message": MARKUP})
        self.open("/config/sources/")
        # Run now is held back without a key; the run itself is answered above.
        self.page.locator("#web-search-run-btn").evaluate("b => { b.disabled = false; }")
        self.page.locator("#web-search-run-btn").click()
        self.assert_shown_as_text(self.page.locator("#web-search-run-result").locator(".."), MARKUP)

    def test_source_name_stays_inside_the_delete_confirmation(self):
        self.open("/config/sources/")
        form = self.page.locator(f'form[data-submit-confirm="Delete source {SOURCE_NAME}?"]')
        form.hover()
        form.locator("button").click()
        self.assert_nothing_ran()
        self.assertEqual(self.dialogs, [f"Delete source {SOURCE_NAME}?"])
        self.store.delete_collection_source.assert_not_called()

    def test_stakeholder_name_stays_inside_the_delete_confirmation(self):
        self.open("/stakeholders/")
        self.page.locator("form[data-submit-confirm] button").click()
        self.assert_nothing_ran()
        self.assertEqual(self.dialogs, [f"Delete {BREAKOUT}?"])
        self.store.delete_stakeholder.assert_not_called()

    def test_accepting_the_confirmation_still_deletes(self):
        self.answer = True
        self.open("/stakeholders/")
        with self.page.expect_navigation():
            self.page.locator("form[data-submit-confirm] button").click()
        self.store.delete_stakeholder.assert_called_once_with("sh-1")

    def test_scope_from_a_drafted_story_is_shown_as_text(self):
        self.reply("/api/draft-story", {"story": "Drafted.", "scope": {"sectors": [MARKUP]}})
        self.open(f"/briefing/{BRIEFING_UUID}/edit")
        self.page.locator("#pane-story-1 .btn-draft-story").dispatch_event("click")
        self.assert_shown_as_text(self.page.locator(".scope-chips-1"), MARKUP)

    def test_overlap_reasons_are_shown_as_text(self):
        self.reply("/api/briefing-overlap-check", {"ok": True, "job_id": "overlap"})
        self.finished_job("overlap", {"overlaps": [{"a": 1, "b": 2, "score": 0.9, "reason": MARKUP}]})
        self.open(f"/briefing/{BRIEFING_UUID}/edit")
        self.page.locator("#btn-check-overlap").dispatch_event("click")
        self.assert_shown_as_text(self.page.locator("#overlap-results"), MARKUP)

    def test_threat_actor_types_in_a_new_story_are_text(self):
        self.open(f"/briefing/{BRIEFING_UUID}/edit")
        self.page.locator("#btn-add-story").dispatch_event("click")
        pills = self.page.locator("#pane-story-3 .actor-type-pills")
        self.assert_shown_as_text(pills, MARKUP)
        self.assertEqual(pills.locator("input").get_attribute("value"), MARKUP)

    def test_cti_tags_after_a_summary_are_shown_as_text(self):
        self.reply(f"/collection/{EVENT_UUID}/summarise", {"ok": True, "job_id": "summary"})
        self.finished_job("summary", {"summarised": True})
        self.reply(f"/collection/{EVENT_UUID}/preview?source=scraper",
                   {"ok": True, "event": {"tags": [{"name": CTI_TAG}]}, "reports": []})
        self.open("/collection/")
        self.page.locator(".create-summary-btn").dispatch_event("click")
        badge = self.page.locator('.tag-row-badge[data-tag^="cti-evaluation:"]')
        badge.wait_for()
        self.assert_nothing_ran()
        self.assertIn("onerror=window.__xss=1>", badge.inner_text())
        self.assertEqual(badge.locator("img").count(), 0)

    def test_a_tag_colour_cannot_add_markup_to_the_preview(self):
        self.reply(f"/collection/{EVENT_UUID}/preview?source=scraper",
                   {"ok": True, "event": {"tags": [{"name": "tlp:clear", "colour": TAG_COLOUR}]},
                    "reports": []})
        self.open("/collection/")
        self.page.locator(".event-preview-link").first.dispatch_event("click")
        self.assert_shown_as_text(self.page.locator("#event-preview-content"), "tlp:clear")


if __name__ == "__main__":
    unittest.main()
