"""The RFIs in the API: that a caller can do what their pages do, under the
same rules.

A new RFI is New, needs its question, and gets the due date of its SLA when it
has none. It leaves New through triage only, which rejects with a reason, and
it takes no response before. What a field refers to has to exist: a
stakeholder, an active PIR, a GIR, a product type. An RFI is handed out under
the strictest TLP of its output formats, and sending its response takes the
publish right. It also pins that the OpenAPI description says what the code
does.

The store runs for real against the autospec of PyMISP of the requirements
tests, which keeps the events in a dict, so what a call returns is what was
stored.

    python -m unittest tests.test_api_v1_rfis
"""

import unittest
import uuid
from datetime import date, timedelta
from types import SimpleNamespace
from unittest import mock

from pymisp import MISPEvent

import config
from notifier import dispatcher
from tests import test_api_v1_requirements
from tests.test_api_v1 import USERS, WRITER
from tests.test_api_v1_requirements import OWNER, UNKNOWN, Requirements
from webapp import audit, misp_store, notify_jobs
from webapp.routes import api_v1, api_v1_rfis
from webapp.routes import rfi as pages

RFI = {"question": "Is the grid targeted?"}
FORMAT = [{"format": "Flash intel alert", "tlp": "amber"}]


class Rfis(Requirements):
    def setUp(self):
        super().setUp()
        self.owner = SimpleNamespace(id=OWNER, uuid=OWNER, name="Grid CISO", role="CISO / Leadership",
                                     organization="Grid", tlp_clearance="amber")
        for patcher in (
            mock.patch.object(config, "API_MAX_TLP", "amber+strict", create=True),
            mock.patch.object(misp_store, "list_stakeholders", side_effect=lambda strict=False: [self.owner]),
            mock.patch.object(dispatcher, "describe_delivery", side_effect=lambda stakeholders: {
                "recipients": len(stakeholders), "recipient_names": [s.name for s in stakeholders],
                "channel_types": [], "channels_by_type": {}}),
            mock.patch.dict(USERS, {"publisher-key": {
                "User": {"id": "10", "email": "publisher@example.org", "org_id": "1"},
                "Role": {**WRITER, "perm_publish": True}}}),
        ):
            patcher.start()
            self.addCleanup(patcher.stop)
        self.start = self.enterContext(mock.patch.object(notify_jobs, "start_preview"))

    def client_for(self, url, key, ssl, timeout):
        misp = super().client_for(url, key, ssl, timeout)
        def add_event_report(ref, report):
            # MISP gives a report its id.
            return self.events[str(ref)].add_event_report(name=report.name, content=report.content,
                                                          id=next(self.ids_given), uuid=str(uuid.uuid4()))

        misp.add_event_report.side_effect = add_event_report
        return misp

    def created(self, key="caller-key", **fields):
        reply = self.api("POST", "/rfis", {**RFI, **fields}, key=key)
        self.assertEqual(reply.status_code, 201, reply.get_data(as_text=True))
        return reply.get_json()

    def stored_rfi(self, **fields):
        """An RFI with a status or TLP the API does not give a new one."""
        event = MISPEvent()
        event.uuid, event.id, event.date = str(uuid.uuid4()), len(self.events) + 1, "2026-12-01"
        label = f"RFI-{event.id:03d}"
        event.info = f"[zsazsa:rfi] {label}"
        obj = misp_store._rfi_obj({"rfi_id": label, **RFI, **fields})
        obj.id = 7
        event.Object.append(obj)
        event.add_tag(config.TAG_RFI)
        self.events[event.uuid] = event
        return event.uuid

    def read(self, uuid):
        return self.api("GET", f"/rfis/{uuid}").get_json()


class Creating(Rfis):
    def test_an_rfi_has_every_field_of_the_form(self):
        pir = self.stored_as("pir", status="Active")
        gir = self.stored_as("gir", status="Active")
        fields = {
            "question": "Is the grid targeted?", "context": "After the outage.", "requester_name": "Ada",
            "requester_team": "SOC", "owner_uuid": OWNER, "priority": "High", "assigned_analyst": "koen",
            "due_date": "2027-01-15", "linked_pir_uuid": pir, "linked_gir_uuid": gir,
            "output_format_list": [{"format": "Flash intel alert", "tlp": "green"},
                                   {"format": "Daily threat briefing", "tlp": "amber+strict"}],
        }
        self.assertEqual(set(fields) | {"owner_name"}, set(api_v1_rfis._FIELDS))
        rfi = self.created(**fields)
        expected = {**fields, "owner_name": "Grid CISO", "status": "New", "rfi_id": "RFI-001",
                    "tlp": "amber+strict", "creator": "rulezet@example.org", "response": "", "triaged_by": ""}
        self.assertEqual({name: rfi[name] for name in expected}, expected)

    def test_a_new_one_has_the_defaults_of_the_form(self):
        rfi = self.created()
        self.assertEqual((rfi["priority"], rfi["due_date"], rfi["tlp"], rfi["sla"]),
                         ("Medium", (date.today() + timedelta(days=5)).isoformat(), "amber", "On track"))
        self.assertEqual(self.created(priority="High")["due_date"], (date.today() + timedelta(days=2)).isoformat())

    def test_the_write_is_the_callers_and_is_audited(self):
        reply = self.api("POST", "/rfis", RFI)
        self.assertEqual({key for key, _ in self.clients}, {"caller-key"})
        entry = audit.get_logs(limit=1)[0]
        self.assertEqual((entry["user"], entry["action"], entry["entity_type"], entry["entity_label"], entry["details"]),
                         ("rulezet@example.org", "create", "rfi", "RFI-001", "api"))
        self.assertEqual(self.api("GET", reply.headers["Location"].removeprefix("/api/v1")).status_code, 200)

    def test_a_value_that_is_not_valid_is_refused_and_named(self):
        retired = self.stored_as("pir", status="Retired")
        self.assertError(self.api("POST", "/rfis", {"context": "x"}), 422, "question is required")
        for body, name in (
            ({"question": " "}, "question"),
            ({"priority": "Urgent"}, "priority"),
            ({"due_date": "next week"}, "due_date"),
            ({"requester_name": "Ada\nLovelace"}, "requester_name"),
            ({"owner_uuid": UNKNOWN}, "owner_uuid"),
            ({"owner_uuid": OWNER, "owner_name": "Ada"}, "not both"),
            ({"linked_pir_uuid": retired}, "not an active PIR"),
            ({"linked_gir_uuid": UNKNOWN}, "is not a GIR"),
            ({"output_format_list": ["Flash intel alert"]}, "list of objects"),
            ({"output_format_list": [{"format": "Flash intel alert"}]}, "list of objects"),
            ({"output_format_list": [{"format": "Pew-pew map", "tlp": "amber"}]}, "not a product type"),
            ({"output_format_list": [{"format": "Flash intel alert", "tlp": "white"}]}, "output_format_list.tlp"),
            ({"status": "Acknowledged"}, "status cannot be set"),
            ({"response": "Yes."}, "response cannot be set"),
        ):
            with self.subTest(body):
                self.assertError(self.api("POST", "/rfis", {**RFI, **body}), 422, name)
        self.assertEqual([e for e in self.events.values() if config.TAG_RFI in {t.name for t in e.tags}], [])

    def test_no_rfi_is_made_above_the_tlp_the_api_hands_out(self):
        reply = self.api("POST", "/rfis", {**RFI, "output_format_list": [{"format": "Flash intel alert", "tlp": "red"}]})
        self.assertError(reply, 422, "TLP:RED")

    def test_a_role_without_tagger_cannot_write(self):
        uuid = self.created()["uuid"]
        for method, path, body in (("POST", "/rfis", RFI), ("PATCH", f"/rfis/{uuid}", {"context": "x"}),
                                   ("DELETE", f"/rfis/{uuid}", None),
                                   ("POST", f"/rfis/{uuid}/triage", {"decision": "acknowledge"})):
            with self.subTest(method=method, path=path):
                self.assertError(self.api(method, path, body, key="reader-key"), 403, "perm_tagger")
        self.assertEqual(self.read(uuid)["status"], "New")

    def test_pirs_misp_could_not_list_are_a_503_not_the_callers_mistake(self):
        pir = self.stored_as("pir", status="Active")

        def search(misp, strict=False, **kwargs):
            # As _search_all does: a failed search raises with strict, and is
            # MISP's error answer without.
            if strict:
                raise RuntimeError("MISP search page 1 failed")
            return {"errors": "down"}

        misp_store._search_all.side_effect = search
        with self.assertLogs("webapp.routes.api_v1", "WARNING"):
            self.assertError(self.api("POST", "/rfis", {**RFI, "linked_pir_uuid": pir}), 503, "PIRs")
        with self.assertLogs("webapp.routes.api_v1", "WARNING"):
            self.assertError(self.api("GET", "/rfis/options"), 503, "PIRs")


class Reading(Rfis):
    def test_closed_ones_are_left_out_unless_asked_for(self):
        self.stored_rfi(status="Closed")
        open_one = self.stored_rfi(status="In Progress", priority="High")
        def listed(**query):
            return [r["uuid"] for r in self.api("GET", "/rfis", **query).get_json()["rfis"]]
        self.assertEqual(listed(), [open_one])
        self.assertEqual(len(listed(closed="1")), 2)
        self.assertEqual(len(listed(status="Closed")), 1)
        self.assertEqual(listed(priority="Low"), [])
        self.assertError(self.api("GET", "/rfis", status="Done"), 422, "status")

    def test_one_above_the_tlp_the_api_hands_out_is_left_out_and_counted(self):
        red = self.stored_rfi(status="In Progress", response="The answer.",
                              output_format_list=[{"format": "Flash intel alert", "tlp": "red"}])
        shown = self.stored_rfi(status="In Progress", output_format_list=FORMAT)
        answer = self.api("GET", "/rfis").get_json()
        self.assertEqual(([r["uuid"] for r in answer["rfis"]], answer["withheld_above_tlp"]), ([shown], 1))
        for path in (f"/rfis/{red}", f"/rfis/{red}/markdown", f"/rfis/{red}/notification"):
            with self.subTest(path):
                self.assertError(self.api("GET", path), 404, "No such RFI")
        self.assertError(self.api("PATCH", f"/rfis/{red}", {"context": "x"}), 404, "No such RFI")
        self.assertNotIn("The answer.", self.api("GET", "/rfis/markdown").get_data(as_text=True))

    def test_no_rfi_answers_below_amber(self):
        with mock.patch.object(config, "API_MAX_TLP", "green"):
            self.assertError(self.api("GET", "/rfis"), 403, "RFIs")

    def test_its_notes_are_read_with_it(self):
        uuid = self.created()["uuid"]
        self.api("POST", f"/rfis/{uuid}/triage", {"decision": "reject", "reason": "A duplicate of RFI-002."})
        self.assertEqual([(n["title"], n["content"]) for n in self.read(uuid)["notes"]],
                         [("Rejection reason", "A duplicate of RFI-002.")])

    def test_the_export_is_the_one_of_the_page(self):
        uuid = self.created(context="After the outage.")["uuid"]
        reply = self.api("GET", f"/rfis/{uuid}/markdown")
        self.assertEqual(reply.mimetype, "text/markdown")
        self.assertIn("## RFI-001\n\n**Question:** Is the grid targeted?", reply.get_data(as_text=True))


class Changing(Rfis):
    def test_the_fields_given_change_and_the_others_are_kept(self):
        made = self.created(context="First", output_format_list=FORMAT)
        self.api("POST", f"/rfis/{made['uuid']}/triage", {"decision": "acknowledge",
                                                          "triage_checklist": ["clear_question"]})
        reply = self.api("PATCH", f"/rfis/{made['uuid']}", {"priority": "Low", "assigned_analyst": "ann"})
        self.assertEqual(reply.status_code, 200, reply.get_data(as_text=True))
        changed = reply.get_json()
        self.assertEqual({name: changed[name] for name in (
            "priority", "assigned_analyst", "context", "output_format_list", "status", "triage_checklist",
            "triaged_by", "rfi_id")},
            {"priority": "Low", "assigned_analyst": "ann", "context": "First", "output_format_list": FORMAT,
             "status": "Acknowledged", "triage_checklist": ["clear_question"], "triaged_by": "rulezet@example.org",
             "rfi_id": "RFI-001"})
        self.assertEqual(self.read(made["uuid"]), changed)

    def test_the_response_waits_for_the_triage(self):
        uuid = self.created()["uuid"]
        self.assertError(self.api("PATCH", f"/rfis/{uuid}", {"response": "Yes."}), 409, "Triage this RFI")
        self.api("POST", f"/rfis/{uuid}/triage", {"decision": "acknowledge"})
        answered = self.api("PATCH", f"/rfis/{uuid}", {"response": "Yes, twice.", "response_confidence": "moderate"})
        self.assertEqual((answered.get_json()["response"], answered.get_json()["response_confidence"]),
                         ("Yes, twice.", "moderate"))
        self.assertError(self.api("PATCH", f"/rfis/{uuid}", {"response_confidence": "certain"}), 422,
                         "response_confidence")

    def test_its_status_moves_after_the_triage_and_never_back_to_new(self):
        uuid = self.created()["uuid"]
        self.assertError(self.api("PATCH", f"/rfis/{uuid}", {"status": "In Progress"}), 409, "Triage this RFI")
        self.api("POST", f"/rfis/{uuid}/triage", {"decision": "acknowledge"})
        for status in ("In Progress", "Delivered", "Closed"):
            with self.subTest(status):
                self.assertEqual(self.api("PATCH", f"/rfis/{uuid}", {"status": status}).get_json()["status"], status)
        self.assertError(self.api("PATCH", f"/rfis/{uuid}", {"status": "New"}), 409, "back to New")

    def test_the_feedback_is_recorded(self):
        uuid = self.stored_rfi(status="Delivered")
        feedback = {"feedback_requirement_met": "Partially", "feedback_on_time": "Yes",
                    "feedback_usefulness": "Very useful", "feedback_suggestions": "More sources."}
        changed = self.api("PATCH", f"/rfis/{uuid}", feedback).get_json()
        self.assertEqual({name: changed[name] for name in feedback}, feedback)
        self.assertError(self.api("PATCH", f"/rfis/{uuid}", {"feedback_on_time": "Late"}), 422,
                         "feedback_on_time has to be one of: Yes, No.")
        self.assertEqual(self.api("PATCH", f"/rfis/{uuid}", {"feedback_on_time": ""}).get_json()["feedback_on_time"], "")

    def test_a_link_is_read_in_any_case_and_a_stored_one_is_kept(self):
        pir = self.stored_as("pir", status="Active")
        gone = "cccccccc-0000-4000-8000-000000000009"
        uuid = self.stored_rfi(status="In Progress", linked_gir_uuid=gone)
        changed = self.api("PATCH", f"/rfis/{uuid}", {"linked_pir_uuid": pir.upper(), "linked_gir_uuid": gone})
        self.assertEqual(changed.status_code, 200, changed.get_data(as_text=True))
        self.assertEqual((changed.get_json()["linked_pir_uuid"], changed.get_json()["linked_gir_uuid"]), (pir, gone))

    def test_a_format_no_longer_offered_is_kept_but_no_other(self):
        kept = [{"format": "Hunt support", "tlp": "amber"}]
        uuid = self.stored_rfi(status="In Progress", output_format_list=kept)
        both = [*kept, {"format": "Flash intel alert", "tlp": "green"}]
        self.assertEqual(self.api("PATCH", f"/rfis/{uuid}", {"output_format_list": both}).get_json()["output_format_list"],
                         both)
        self.assertError(self.api("PATCH", f"/rfis/{uuid}", {"output_format_list": [
            {"format": "Pew-pew map", "tlp": "amber"}]}), 422, "Pew-pew map")
        self.assertError(self.api("PATCH", f"/rfis/{uuid}", {"output_format_list": [
            {"format": "Hunt support", "tlp": "red"}]}), 422, "TLP:RED")

    def test_one_that_is_not_there_is_a_404(self):
        for method, path, body in (("GET", f"/rfis/{UNKNOWN}", None), ("PATCH", f"/rfis/{UNKNOWN}", {"context": "x"}),
                                   ("DELETE", f"/rfis/{UNKNOWN}", None),
                                   ("POST", f"/rfis/{UNKNOWN}/triage", {"decision": "acknowledge"})):
            with self.subTest(method=method, path=path):
                self.assertError(self.api(method, path, body), 404, "No such RFI")
        # A PIR is no RFI.
        self.assertError(self.api("GET", f"/rfis/{self.made()['uuid']}"), 404, "No such RFI")


class Triage(Rfis):
    def test_acknowledging_it_records_who_and_the_checklist(self):
        uuid = self.created()["uuid"]
        reply = self.api("POST", f"/rfis/{uuid}/triage", {"decision": "acknowledge",
                                                          "triage_checklist": ["clear_question", "not_duplicate"]})
        self.assertEqual(reply.status_code, 200, reply.get_data(as_text=True))
        rfi = reply.get_json()
        self.assertEqual((rfi["status"], rfi["triaged_by"], rfi["triaged_at"], rfi["triage_checklist"]),
                         ("Acknowledged", "rulezet@example.org", date.today().isoformat(),
                          ["clear_question", "not_duplicate"]))
        entry = audit.get_logs(limit=1)[0]
        self.assertEqual((entry["action"], entry["entity_label"], entry["details"]), ("triage", "RFI-001", "api"))

    def test_rejecting_it_closes_it_and_takes_a_reason(self):
        uuid = self.created()["uuid"]
        self.assertError(self.api("POST", f"/rfis/{uuid}/triage", {"decision": "reject"}), 422, "reason is required")
        rejected = self.api("POST", f"/rfis/{uuid}/triage", {"decision": "reject", "reason": "Out of scope."}).get_json()
        self.assertEqual((rejected["status"], rejected["rejection_reason"]), ("Closed", "Out of scope."))

    def test_it_is_triaged_once(self):
        uuid = self.created()["uuid"]
        self.api("POST", f"/rfis/{uuid}/triage", {"decision": "acknowledge"})
        self.assertError(self.api("POST", f"/rfis/{uuid}/triage", {"decision": "reject", "reason": "x"}), 409,
                         "already been triaged")
        for body, name in (({}, "decision is required"), ({"decision": "approve"}, "decision"),
                           ({"decision": "acknowledge", "triage_checklist": ["looks_fine"]}, "triage_checklist")):
            with self.subTest(body):
                self.assertError(self.api("POST", f"/rfis/{uuid}/triage", body), 422, name)


class Notifying(Rfis):
    def test_it_waits_for_the_triage(self):
        uuid = self.created(owner_uuid=OWNER)["uuid"]
        self.assertError(self.api("GET", f"/rfis/{uuid}/notification"), 409, "Triage this RFI")
        self.assertError(self.api("POST", f"/rfis/{uuid}/notification", {}), 409, "Triage this RFI")
        self.start.assert_not_called()

    def test_the_question_goes_to_the_owner(self):
        uuid = self.stored_rfi(status="Acknowledged", owner_uuid=OWNER, owner_name="Grid CISO")
        preview = self.api("GET", f"/rfis/{uuid}/notification").get_json()
        self.assertEqual((preview["recipient_names"], preview["not_cleared"]), (["Grid CISO"], ""))
        reply = self.api("POST", f"/rfis/{uuid}/notification", {"markdown": "Short version."})
        self.assertEqual((reply.status_code, reply.get_json()["markdown"]), (202, "Short version."))
        self.assertEqual(self.start.call_args.kwargs["entity_label"], "RFI-001")

    def test_sending_the_response_takes_the_publish_right(self):
        uuid = self.stored_rfi(status="Delivered", owner_uuid=OWNER, response="Yes.", output_format_list=FORMAT)
        self.assertError(self.api("POST", f"/rfis/{uuid}/notification", {}), 403, "publish rights")
        self.start.assert_not_called()
        self.assertEqual(self.api("POST", f"/rfis/{uuid}/notification", {}, key="publisher-key").status_code, 202)

    def test_the_response_goes_out_under_the_strictest_tlp_of_its_formats(self):
        uuid = self.stored_rfi(status="Delivered", owner_uuid=OWNER, response="Yes.", output_format_list=[
            {"format": "Flash intel alert", "tlp": "green"}, {"format": "Daily threat briefing", "tlp": "amber+strict"}])
        preview = self.api("GET", f"/rfis/{uuid}/notification").get_json()
        self.assertEqual((preview["recipient_count"], preview["not_cleared"]),
                         (0, "Grid CISO is not cleared for TLP:AMBER+STRICT"))
        self.assertIn("**TLP:** TLP:AMBER+STRICT", preview["markdown"])

    def test_an_owner_not_cleared_for_the_response_is_not_sent_it(self):
        self.owner.tlp_clearance = "green"
        uuid = self.stored_rfi(status="Delivered", owner_uuid=OWNER, response="Yes.", output_format_list=FORMAT)
        self.assertError(self.api("POST", f"/rfis/{uuid}/notification", {}, key="publisher-key"), 409,
                         "Grid CISO is not cleared for TLP:AMBER")
        self.start.assert_not_called()


class Deleting(Rfis):
    def test_it_is_deleted_and_audited(self):
        made = self.created()
        self.assertEqual(self.api("DELETE", f"/rfis/{made['uuid']}").status_code, 204)
        self.assertNotIn(made["uuid"], self.events)
        entry = audit.get_logs(limit=1)[0]
        self.assertEqual((entry["action"], entry["entity_label"]), ("delete", "RFI-001"))


class TheDescription(Rfis):
    properties = test_api_v1_requirements.TheDescription.properties

    def setUp(self):
        super().setUp()
        self.schemas = api_v1._OPENAPI["components"]["schemas"]

    def test_it_has_the_fields_a_caller_sets(self):
        self.assertEqual(set(self.properties("NewRfi")), set(api_v1_rfis._FIELDS))
        self.assertEqual(set(self.properties("RfiChanges")),
                         set(api_v1_rfis._FIELDS) | set(api_v1_rfis._CHANGE_ONLY_FIELDS))

    def test_it_has_what_a_read_returns(self):
        described = set(self.schemas["Rfi"]["properties"])
        self.assertEqual(described, set(self.read(self.created()["uuid"])))

    def test_its_choices_are_those_of_the_pages(self):
        fields = self.properties("RfiChanges")
        for name, choices in (("priority", pages.RFI_PRIORITIES), ("status", pages.RFI_STATUSES),
                              ("feedback_usefulness", pages.FEEDBACK_USEFULNESS)):
            with self.subTest(name):
                self.assertEqual(fields[name]["enum"], choices)
        triage = self.schemas["RfiTriage"]["properties"]
        self.assertEqual(triage["decision"]["enum"], list(pages.TRIAGE_DECISIONS))
        self.assertEqual(triage["triage_checklist"]["items"]["enum"], api_v1_rfis._TRIAGE_KEYS)

    def test_every_call_is_described(self):
        paths = api_v1._OPENAPI["paths"]
        for path, methods in (("/rfis", {"get", "post"}), ("/rfis/{uuid}", {"get", "patch", "delete"}),
                              ("/rfis/{uuid}/triage", {"post"}), ("/rfis/markdown", {"get"}),
                              ("/rfis/{uuid}/markdown", {"get"}), ("/rfis/{uuid}/notification", {"get", "post"}),
                              ("/rfis/options", {"get"})):
            with self.subTest(path):
                self.assertEqual(set(paths[path]) - {"parameters"}, methods)


if __name__ == "__main__":
    unittest.main()
