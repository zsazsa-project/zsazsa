"""The MCP server's tools for RFIs, stakeholders and for writing products,
through zsazsa's API on this host with the caller's key.

A stakeholder counts as TLP:AMBER, as a requirement does. No TLP above
MCP_MAX_TLP is set on an RFI or a product, and one above it is left alone with
the answer the API gives for one that is not there, so a caller cannot tell
it exists. A campaign a source took above it comes back without its content.
Each tool takes the fields of its API call and no other.

The API runs on its own test cases' stand-ins (tests/test_api_v1*.py), and
ApiOnThisHost hands the server's HTTP calls to its test client.

    python -m unittest tests.test_mcp_server_records
"""

import json
import unittest
from unittest import mock

from mcp.server.mcpserver.exceptions import ToolError

import config
from mcp_server import server
from tests.test_api_v1 import NEW_UUID, UUID, Api
from tests.test_api_v1_campaigns import A, B, RED, CampaignApi
from tests.test_api_v1_rfis import FORMAT, Rfis
from tests.test_api_v1_stakeholders import ORG, Stakeholders
from tests.test_api_v1_threat_actor_profiles import STORED, TapApi
from tests.test_mcp_server import ApiOnThisHost
from webapp import audit, misp_store
# One import each: gitleaks takes the second of two module names on one import line for an API key.
from webapp.routes import api_v1
from webapp.routes import api_v1_campaigns
from webapp.routes import api_v1_rfis
from webapp.routes import api_v1_stakeholders
from webapp.routes import api_v1_threat_actor_profiles


class RfiTools(ApiOnThisHost, Rfis):
    def test_an_rfi_goes_from_intake_to_its_response_as_the_caller(self):
        self.assertIn("clear_question", server.rfi_options()["triage_checklist"])
        made = server.create_rfi({"question": "Is the grid targeted?", "priority": "High", "output_format_list": FORMAT})
        self.assertEqual((made["rfi_id"], made["status"]), ("RFI-001", "New"))
        self.assertRaisesRegex(ToolError, "Triage this RFI", server.update_rfi, made["uuid"], {"response": "Yes."})
        self.assertEqual(server.triage_rfi(made["uuid"], "acknowledge", triage_checklist=["clear_question"])["status"],
                         "Acknowledged")
        answered = server.update_rfi(made["uuid"], {"response": "Yes, twice.", "status": "Delivered"})
        self.assertEqual((answered["response"], answered["status"]), ("Yes, twice.", "Delivered"))
        self.assertEqual([r["uuid"] for r in server.list_rfis(status="Delivered")["rfis"]], [made["uuid"]])
        self.assertEqual(server.get_rfi(made["uuid"])["triage_checklist"], ["clear_question"])
        self.assertEqual(server.delete_rfi(made["uuid"]), {"done": True})
        self.assertEqual(server.list_rfis()["total"], 0)
        entries = audit.get_logs(limit=50)
        self.assertEqual({e["user"] for e in entries}, {"rulezet@example.org"})
        self.assertLessEqual({("mcp-create-rfi", "mcp"), ("create", "rfi"), ("mcp-triage-rfi", "mcp"),
                              ("triage", "rfi"), ("mcp-delete-rfi", "mcp"), ("delete", "rfi")},
                             {(e["action"], e["entity_type"]) for e in entries})

    def test_one_above_the_ceiling_is_left_out_and_left_alone(self):
        # The API hands out amber+strict, this server amber.
        strict = self.stored_rfi(status="Acknowledged", response="The answer.",
                                 output_format_list=[{"format": "Flash intel alert", "tlp": "amber+strict"}])
        shown = self.stored_rfi(status="Acknowledged", output_format_list=FORMAT)
        listed = server.list_rfis()
        self.assertEqual(([r["uuid"] for r in listed["rfis"]], listed["withheld_above_tlp_ceiling"]), ([shown], 1))
        for call in (lambda: server.get_rfi(strict), lambda: server.update_rfi(strict, {"context": "x"}),
                     lambda: server.triage_rfi(strict, "reject", reason="x"), lambda: server.delete_rfi(strict)):
            with self.assertRaisesRegex(ToolError, "No such RFI"):
                call()
        self.assertEqual(self.read(strict)["context"], "")
        self.assertIn(strict, self.events)

    def test_no_tlp_above_the_ceiling_is_set(self):
        too_strict = [{"format": "Flash intel alert", "tlp": "amber+strict"}]
        with self.assertRaisesRegex(ToolError, "TLP:AMBER\\+STRICT"):
            server.create_rfi({"question": "Is the grid targeted?", "output_format_list": too_strict})
        uuid = self.stored_rfi(status="Acknowledged", output_format_list=FORMAT)
        with self.assertRaisesRegex(ToolError, "TLP:AMBER\\+STRICT"):
            server.update_rfi(uuid, {"output_format_list": too_strict})
        self.assertEqual(self.read(uuid)["output_format_list"], FORMAT)

    def test_the_audit_log_gets_the_fields_not_the_request(self):
        made = server.create_rfi({"question": "Is the grid targeted?", "requester_name": "Ada"})
        server.triage_rfi(made["uuid"], "acknowledge")
        server.update_rfi(made["uuid"], {"response": "Confidential answer."})
        entries = [e for e in audit.get_logs(limit=50) if e["entity_type"] == "mcp"]
        self.assertFalse([e for e in entries if "grid" in e["details"] or "Ada" in e["details"]
                          or "Confidential" in e["details"]])

    def test_they_count_as_amber(self):
        with mock.patch.object(config, "MCP_MAX_TLP", "green"), self.assertRaisesRegex(ToolError, "TLP:AMBER"):
            server.list_rfis()


class StakeholderTools(ApiOnThisHost, Stakeholders):
    def test_a_stakeholder_is_made_changed_exported_and_deleted_as_the_caller(self):
        self.assertIn(ORG, [o["uuid"] for o in server.stakeholder_options()["organisations"]])
        made = server.create_stakeholder({"name": "Grid CISO", "role": "CISO / Leadership", "organization": ORG,
                                          "contacts": [{"type": "Email", "value": "ciso@grid.example"}]})
        self.assertEqual(server.update_stakeholder(made["uuid"], {"interest": 8})["interest"], 8)
        self.assertEqual(server.list_stakeholders(role="CISO / Leadership")["total"], 1)
        self.assertEqual(server.list_stakeholders(role="SOC")["total"], 0)
        self.assertEqual(server.get_stakeholder(made["uuid"])["organization_name"], "Grid operator")
        self.assertIn("Grid CISO", server.export_stakeholders(made["uuid"])["markdown"])
        self.assertEqual(server.delete_stakeholder(made["uuid"]), {"done": True})
        self.assertEqual(server.list_stakeholders()["total"], 0)
        entries = audit.get_logs(limit=50)
        self.assertEqual({e["user"] for e in entries}, {"rulezet@example.org"})
        self.assertLessEqual({("mcp-create-stakeholder", "mcp"), ("create", "stakeholder"),
                              ("mcp-delete-stakeholder", "mcp"), ("delete", "stakeholder")},
                             {(e["action"], e["entity_type"]) for e in entries})

    def test_the_list_sorts_as_its_page(self):
        for name, role in (("Grid CISO", "CISO / Leadership"), ("Analyst", "SOC")):
            server.create_stakeholder({"name": name, "role": role})
        def names(**order):
            return [s["name"] for s in server.list_stakeholders(**order)["stakeholders"]]
        self.assertEqual(names(), ["Analyst", "Grid CISO"])
        self.assertEqual(names(descending=True), ["Grid CISO", "Analyst"])
        self.assertEqual(names(sort="role"), ["Grid CISO", "Analyst"])

    def test_the_audit_log_gets_no_contact_details(self):
        made = server.create_stakeholder({"name": "Grid CISO",
                                          "contacts": [{"type": "Email", "value": "ciso@grid.example"}]})
        server.update_stakeholder(made["uuid"], {"contacts": [{"type": "Phone", "value": "+32 2 000 00 00"}]})
        entries = [e for e in audit.get_logs(limit=50) if e["entity_type"] == "mcp"]
        self.assertEqual([json.loads(e["details"])["arguments"]["fields"] for e in entries],
                         [["contacts"], ["contacts", "name"]])
        self.assertFalse([e for e in entries if "grid.example" in e["details"] or "+32" in e["details"]])

    def test_without_the_api_the_tool_says_so(self):
        with mock.patch.object(config, "API_ENABLED", False), self.assertRaisesRegex(ToolError, "API is switched off"):
            server.list_stakeholders()

    def test_they_count_as_amber(self):
        with mock.patch.object(config, "MCP_MAX_TLP", "green"), self.assertRaisesRegex(ToolError, "TLP:AMBER"):
            server.create_stakeholder({"name": "Grid CISO"})
        self.assertEqual(self.events, {})

    def test_the_api_tells_what_is_wrong(self):
        with self.assertRaisesRegex(ToolError, "organization"):
            server.create_stakeholder({"name": "Grid CISO", "organization": "nowhere"})


class DetectionRequestTools(ApiOnThisHost, Api):
    def test_a_request_is_made_and_changed(self):
        made = server.create_detection_request({"title": "Detect WMI", "technique": ["T1047"]})
        self.assertEqual((made["der_id"], made["tlp"]), ("DER-00043", "amber"))
        self.assertEqual(server.update_detection_request(UUID, {"priority": "Critical"})["priority"], "Critical")

    def test_nothing_is_written_above_the_ceiling(self):
        with mock.patch.object(config, "MCP_MAX_TLP", "green"):
            with self.assertRaisesRegex(ToolError, "TLP:AMBER is above"):
                server.create_detection_request({"title": "Detect WMI"})
            with self.assertRaisesRegex(ToolError, "TLP:RED is above"):
                server.update_detection_request(UUID, {"tlp": "red"})
            # The stored request is amber, so for this server it is not there.
            with self.assertRaises(ToolError) as above:
                server.update_detection_request(UUID, {"priority": "Low"})
        with self.assertRaises(ToolError) as missing:
            server.update_detection_request(NEW_UUID, {"priority": "Low"})
        self.assertEqual(str(above.exception), str(missing.exception))
        misp_store.create_der.assert_not_called()
        misp_store._write_der.assert_not_called()

    def test_a_value_that_is_no_tlp_is_refused_by_the_api(self):
        with self.assertRaisesRegex(ToolError, "The TLP has to be one of"):
            server.create_detection_request({"title": "Detect WMI", "tlp": "purple"})

    def test_a_uuid_is_checked_before_the_api_is_asked(self):
        with self.assertRaisesRegex(ToolError, "not a UUID"):
            server.update_detection_request("42", {"priority": "Low"})


class CampaignTools(ApiOnThisHost, CampaignApi):
    def test_a_campaign_is_started_from_stories_and_written(self):
        made = server.create_campaign_profile("ARTEX", [{"event_uuid": A, "source_id": "news"}])
        self.assertEqual((made["tlp"], [s["event_uuid"] for s in made["sources"]]), ("green", [A]))
        made = server.add_campaign_sources(made["uuid"], [{"event_uuid": B, "source_id": "news"}])
        self.assertEqual(made["tlp"], "amber")
        changed = server.update_campaign_profile(made["uuid"], {"executive_summary": "Phishing of tenants.",
                                                                "review_state": "pending-review"})
        self.assertEqual((changed["executive_summary"], changed["review_state"]),
                         ("Phishing of tenants.", "pending-review"))
        self.assertEqual([s["event_uuid"] for s in server.remove_campaign_source(made["uuid"], B)["sources"]], [A])

    def test_a_source_that_takes_it_above_the_ceiling_leaves_only_its_uuid(self):
        made = server.create_campaign_profile("ARTEX", [{"event_uuid": A, "source_id": "news"}])
        with mock.patch.object(config, "API_MAX_TLP", "red", create=True):
            answer = server.add_campaign_sources(made["uuid"], [{"event_uuid": RED, "source_id": "news"}])
        self.assertEqual(answer, {"uuid": made["uuid"], "tlp": "red", "withheld_above_tlp_ceiling": 1})
        for write in (lambda uuid: server.update_campaign_profile(uuid, {"executive_summary": "x"}),
                      lambda uuid: server.add_campaign_sources(uuid, [{"event_uuid": B, "source_id": "news"}]),
                      lambda uuid: server.remove_campaign_source(uuid, RED),
                      lambda uuid: server.delete_product("campaign_profile", uuid)):
            with mock.patch.object(config, "API_MAX_TLP", "red", create=True):
                with self.assertRaises(ToolError) as above:
                    write(made["uuid"])
                with self.assertRaises(ToolError) as missing:
                    write(B)
            self.assertEqual(str(above.exception), str(missing.exception))
        with mock.patch.object(config, "API_MAX_TLP", "red", create=True):
            stored = self.client.get(f"/api/v1/campaign-profiles/{made['uuid']}",
                                     headers={"Authorization": "caller-key"})
        # Nothing was changed: the summary is empty and the sources are as they were.
        self.assertEqual(stored.get_json()["executive_summary"], "")
        self.assertEqual([s["event_uuid"] for s in stored.get_json()["sources"]], [A, RED])

    def test_a_draft_is_deleted(self):
        made = server.create_campaign_profile("Lumma wave")
        self.assertEqual(server.delete_product("campaign_profile", made["uuid"]), {"done": True})
        self.assertEqual(self.misp.events, {})


class ThreatActorProfileTools(ApiOnThisHost, TapApi):
    def test_a_profile_is_made_changed_and_deleted(self):
        made = server.create_threat_actor_profile({"title": "Fighting Ursa", "audience": ["SOC"],
                                                   "threat_actors": ["APT28"]})
        self.assertEqual((made["status"], made["tlp"], made["threat_actors"]), ("Draft", "amber", ["APT28"]))
        self.assertEqual(server.update_threat_actor_profile(STORED, {"motivation": "Espionage"})["motivation"],
                         "Espionage")
        self.assertEqual(server.delete_product("threat_actor_profile", STORED), {"done": True})
        self.assertNotIn(STORED, self.taps)

    def test_a_published_profile_is_left_alone(self):
        self.taps[STORED].status = "Published"
        with self.assertRaisesRegex(ToolError, "published"):
            server.delete_product("threat_actor_profile", STORED)
        self.assertIn(STORED, self.taps)


class TheFields(unittest.TestCase):
    def test_each_tool_takes_the_fields_of_its_api_call(self):
        for typed, fields in ((server.NewRfi, api_v1_rfis._FIELDS),
                              (server.RfiChanges, {**api_v1_rfis._FIELDS, **api_v1_rfis._CHANGE_ONLY_FIELDS}),
                              (server.StakeholderFields, api_v1_stakeholders._FIELDS),
                              (server.DetectionRequestChanges, api_v1._FIELDS),
                              (server.NewDetectionRequest, {**api_v1._FIELDS, **api_v1._CREATE_ONLY_FIELDS}),
                              (server.CampaignChanges, api_v1_campaigns._FIELDS),
                              (server.ThreatActorProfileFields, api_v1_threat_actor_profiles._FIELDS)):
            with self.subTest(typed.__name__):
                self.assertEqual(set(typed.__annotations__), set(fields))
        self.assertEqual(set(server.CampaignSource.__annotations__), {"event_uuid", "source_id"})
        self.assertEqual(set(server.OutputFormat.__annotations__), {"format", "tlp"})


if __name__ == "__main__":
    unittest.main()
