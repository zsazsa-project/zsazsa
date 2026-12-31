"""Starter files are local defaults. The source TLP applies even without one."""

import tempfile
import unittest
from datetime import date
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from bs4 import BeautifulSoup
from werkzeug.datastructures import MultiDict

import config
from webapp import audit, collection_cache, create_app, job_store, misp_store, product_log, starter_templates
from webapp.routes import flash_intel

NEW = "/products/flash-intel/new"
FIRST = "11111111-2222-3333-4444-555555555555"
SECOND = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"


def event(uuid, *tags):
    return {"uuid": uuid, "info": "Event title", "tags": list(tags), "reports": [],
            "attributes": [], "source_id": "scraper", "source_label": "Scraper"}


class StarterFiles(unittest.TestCase):
    def setUp(self):
        self.folder = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(mock.patch.object(starter_templates, "DIRECTORY", self.folder))

    def test_reads_new_files_on_demand_and_preserves_markdown(self):
        self.assertEqual(starter_templates.flash_intel_templates(), [])
        (self.folder / "local.md").write_text(
            "# Local\n\n## Summary\n\n**[[title]]**\n\n- One\n  - Two\n\n## TLP\nAMBER+STRICT\n",
            encoding="utf-8")
        self.assertEqual(starter_templates.flash_intel_templates(), [
            {"name": "Local", "fields": {"summary": "**[[title]]**\n\n- One\n  - Two", "tlp": "amber+strict"}}
        ])

    def test_invalid_files_do_not_hide_a_good_one(self):
        bad = ["", "## Summary\nText", "# Only a title", "# Test\n## Summary\n",
               "# Test\n## Audience\nSOC", "# Test\n## Summary\na\n## Summary\nb",
               "# Test\n## TLP\ninvalid", "# Test\n## Summary\n[[config]]",
               "# Test\n## Summary\n{{ title }}", "# Test\n## Action required\na\nb",
               "# Test\n## Summary\n" + "x" * 65536]
        for i, body in enumerate(bad):
            (self.folder / f"{i}.md").write_text(body, encoding="utf-8")
        (self.folder / "binary.md").write_bytes(b"\xff")
        (self.folder / "valid.md").write_text("# Test\n## Summary\nGood", encoding="utf-8")
        with self.assertLogs(starter_templates.logger, "WARNING"):
            self.assertEqual(starter_templates.flash_intel_templates(),
                             [{"name": "Test", "fields": {"summary": "Good"}}])

    def test_skips_links_and_other_extensions(self):
        other = self.folder / "other.txt"
        other.write_text("# Other\n## Summary\nNot a template", encoding="utf-8")
        (self.folder / "link.md").symlink_to(other)
        self.assertEqual(starter_templates.flash_intel_templates(), [])


class NewAlert(unittest.TestCase):
    def setUp(self):
        tmp = Path(self.enterContext(tempfile.TemporaryDirectory()))
        for patch in (
            mock.patch.object(config, "DB_FILE", str(tmp / "test.db"), create=True),
            mock.patch.object(config, "LOG_FILE", str(tmp / "test.log"), create=True),
            mock.patch.object(config, "MISP_SESSION_REDIRECT_TO_LOGIN", False),
            mock.patch.object(collection_cache, "start_worker"),
            mock.patch.object(job_store, "_command", return_value=None),
            mock.patch.object(audit, "record"),
            mock.patch.object(product_log, "log_product_sources"),
        ):
            self.enterContext(patch)
        for name in ("list_selectable_pirs", "galaxy_geography", "galaxy_sectors",
                     "galaxy_threat_actors", "galaxy_mitre_attack_patterns"):
            self.enterContext(mock.patch.object(misp_store, name, return_value=[]))
        self.fetch = self.enterContext(mock.patch.object(misp_store, "fetch_source_events", return_value=[]))
        self.create = self.enterContext(mock.patch.object(misp_store, "create_fia", return_value=(FIRST, "FIA-1")))
        app = create_app()
        app.testing = True
        self.client = app.test_client()
        with self.client.session_transaction() as session:
            session["_csrf_token"] = "tok"

    def test_blank_form_offers_the_example_without_applying_it(self):
        page = BeautifulSoup(self.client.get(NEW).data, "html.parser")
        self.assertIn("Credential leak", page.select_one("#starter-template").text)
        self.assertFalse(page.select_one('[name="summary"]').text.strip())
        self.assertEqual(page.select_one('[name="tlp"][checked]')["value"], "amber")

    def test_no_picker_without_templates_or_when_editing(self):
        with mock.patch.object(flash_intel, "flash_intel_templates", return_value=[]):
            self.assertNotIn(b"Start from a template", self.client.get(NEW).data)
        stored = flash_intel._form_data(MultiDict(), "FIA-1")
        stored["feedback_deadline"] = date(2027, 1, 2)
        with mock.patch.object(misp_store, "get_fia", return_value=SimpleNamespace(uuid=FIRST, **stored)):
            reply = self.client.get(f"/products/flash-intel/{FIRST}/edit")
            self.assertEqual(reply.status_code, 200)
            self.assertNotIn(b"Start from a template", reply.data)
            self.assertIn(b'value="2027-01-02"', reply.data)

    def test_source_lookup_returns_the_strictest_tag_for_a_manually_added_source(self):
        self.fetch.return_value = [event(FIRST, "tlp:clear", " TLP:AMBER-STRICT ")]
        reply = self.client.get("/products/flash-intel/source-event-meta", query_string={"event": FIRST})
        self.assertEqual(reply.json["tlp"], "amber+strict")

    def test_both_prefill_paths_keep_the_title_and_strictest_source_tlp(self):
        self.fetch.return_value = [event(FIRST, "tlp:green"), event(SECOND, "TLP:AMBER_STRICT")]
        sources = [FIRST + "|scraper", SECOND]
        for response in (self.client.get(NEW, query_string={"source": sources}),
                         self.client.post(NEW, data={"csrf_token": "tok", "prefill_only": "1", "source": sources})):
            page = BeautifulSoup(response.data, "html.parser")
            self.assertEqual(page.select_one('[name="title"]')["value"], "Event title")
            self.assertEqual(page.select_one('[name="tlp"][checked]')["value"], "amber+strict")
            self.assertTrue(page.select_one("#starter-template"))
        self.create.assert_not_called()

    def save(self, *sources, tlp="green", action="save"):
        return self.client.post(NEW, data={"csrf_token": "tok", "title": "Alert", "summary": "Analyst text",
                                          "audience": "SOC", "action": action, "tlp": tlp,
                                          "feedback_deadline": "2027-01-02", "source_event_url_item": list(sources)})

    def test_save_and_submit_recheck_the_sources_without_trusting_the_browser(self):
        for action, state in (("save", "draft"), ("submit", misp_store.FIA_REVIEW_PENDING)):
            self.fetch.return_value = [event(FIRST, "tlp:white", "tlp:green"), event(SECOND, "tlp:red")]
            self.assertEqual(self.save(FIRST, SECOND, action=action).status_code, 302)
            data = self.create.call_args.args[0]
            self.assertEqual(data["tlp"], "red")
            self.assertEqual(data["summary"], "Analyst text")
            self.assertEqual(data["review_state"], state)
            self.assertEqual(data["source_event_uuids"], [FIRST, SECOND])

    def test_no_source_stricter_choice_and_unknown_tag(self):
        for tags, chosen, expected in ((None, "clear", "clear"), ([], "green", "amber"),
                                       (["tlp:green"], "red", "red"),
                                       (["tlp:unknown"], "green", "red")):
            self.fetch.return_value = [] if tags is None else [event(FIRST, *tags)]
            self.assertEqual(self.save(*([] if tags is None else [FIRST]), tlp=chosen).status_code, 302)
            self.assertEqual(self.create.call_args.args[0]["tlp"], expected)

    def test_logging_failure_does_not_offer_to_create_the_alert_again(self):
        with mock.patch.object(audit, "record", side_effect=OSError), self.assertLogs(flash_intel.logger):
            response = self.save()
        self.create.assert_called_once()
        self.assertEqual(response.status_code, 302)
        self.assertIn(FIRST, response.location)

    def test_unavailable_source_stops_creation_and_preserves_input(self):
        self.fetch.return_value = [event(FIRST, "tlp:green")]
        response = self.save(FIRST, SECOND)
        self.create.assert_not_called()
        self.assertIn(b"Could not verify the TLP of every source event", response.data)
        page = BeautifulSoup(response.data, "html.parser")
        self.assertIn("Analyst text", page.select_one('[name="summary"]').text)
        self.assertEqual(page.select_one('[name="feedback_deadline"]')["value"], "2027-01-02")
        self.assertIn(SECOND, page.select(".source-uuid-input")[1]["value"])
