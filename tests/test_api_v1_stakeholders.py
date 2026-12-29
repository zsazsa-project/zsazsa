"""The stakeholders in the API: that a caller can do what their pages do,
under the same rules.

A stakeholder needs a name. What a field refers to has to exist: a role, an
organisation, a product type, a notification channel that is switched on.
Raising a TLP clearance and automated delivery take the publish right, a
channel that is switched off keeps its subscribers, and a stakeholder that
owns a requirement is not deleted. It also pins that the OpenAPI description says what the code does.

The store runs for real against the autospec of PyMISP of the requirements
tests, which keeps the events in a dict, so what a call returns is what was
stored.

    python -m unittest tests.test_api_v1_stakeholders
"""

import unittest
from types import SimpleNamespace
from unittest import mock

from notifier import dispatcher
from tests.test_api_v1 import USERS, WRITER
from tests.test_api_v1_requirements import UNKNOWN, Requirements
from webapp import audit, misp_store, org_store
from webapp.models import CONTACT_TYPES, STAKEHOLDER_ROLES, STAKEHOLDER_TYPES, TLP_LEVELS
from webapp.routes import api_v1, api_v1_stakeholders

ORG = "cccccccc-0000-4000-8000-000000000001"
REAL_LIST_STAKEHOLDERS = misp_store.list_stakeholders
CHANNELS = [{"id": "soc-mail", "name": "SOC mail", "type": "email", "enabled": True},
            {"id": "paused", "name": "Paused", "type": "mattermost", "enabled": False}]


class Stakeholders(Requirements):
    def setUp(self):
        super().setUp()
        for patcher in (
            # The requirements tests stand in for the stakeholders; here they are stored.
            mock.patch.object(misp_store, "list_stakeholders", REAL_LIST_STAKEHOLDERS),
            mock.patch.object(org_store, "list_organisations",
                              return_value=[SimpleNamespace(uuid=ORG, name="Grid operator")]),
            mock.patch.object(dispatcher, "notification_channels", return_value=CHANNELS),
            mock.patch.dict(USERS, {"publisher-key": {
                "User": {"id": "10", "email": "publisher@example.org", "org_id": "1"},
                "Role": {**WRITER, "perm_publish": True}}}),
        ):
            patcher.start()
            self.addCleanup(patcher.stop)

    def created(self, key="caller-key", **fields):
        reply = self.api("POST", "/stakeholders", {"name": "SOC lead", **fields}, key=key)
        self.assertEqual(reply.status_code, 201, reply.get_data(as_text=True))
        return reply.get_json()


class Creating(Stakeholders):
    def test_a_stakeholder_has_every_field_of_the_form(self):
        fields = {
            "name": "Grid CISO", "stakeholder_type": "Internal", "role": "CISO / Leadership", "organization": ORG,
            "contacts": [{"type": "Email", "value": "ciso@grid.example", "preferred": False},
                         {"type": "Phone", "value": "+32 2 000 00 00", "preferred": True}],
            "tlp_clearance": "amber+strict", "subscriptions": {"Flash intel alert": "after-approval"},
            "notification_channels": ["soc-mail"], "influence": 9, "interest": 3,
            "engagement_strategy": "Quarterly briefing", "notes": "Prefers calls.",
        }
        self.assertEqual(set(fields), set(api_v1_stakeholders._FIELDS))
        # A clearance above amber takes the publish right.
        stakeholder = self.created(key="publisher-key", **fields)
        self.assertEqual({name: stakeholder[name] for name in fields}, fields)
        self.assertEqual((stakeholder["organization_name"], stakeholder["quadrant"], stakeholder["owns"]),
                         ("Grid operator", "Keep Satisfied", []))

    def test_a_new_one_has_the_defaults_of_the_store(self):
        stakeholder = self.created(contacts=[{"type": "Email", "value": "soc@grid.example"}])
        self.assertEqual({name: stakeholder[name] for name in (
            "stakeholder_type", "tlp_clearance", "influence", "interest", "subscriptions", "notification_channels")},
            {"stakeholder_type": "External", "tlp_clearance": "amber", "influence": 5, "interest": 5,
             "subscriptions": {}, "notification_channels": []})
        # The first contact is the preferred one when none is, as on the form.
        self.assertEqual(stakeholder["contacts"], [{"type": "Email", "value": "soc@grid.example", "preferred": True}])

    def test_the_write_is_the_callers_and_is_audited(self):
        reply = self.api("POST", "/stakeholders", {"name": "SOC lead"})
        self.assertEqual({key for key, _ in self.clients}, {"caller-key"})
        entry = audit.get_logs(limit=1)[0]
        self.assertEqual((entry["user"], entry["action"], entry["entity_type"], entry["entity_label"], entry["details"]),
                         ("rulezet@example.org", "create", "stakeholder", "SOC lead", "api"))
        self.assertEqual(self.api("GET", reply.headers["Location"].removeprefix("/api/v1")).status_code, 200)

    def test_a_value_that_is_not_valid_is_refused_and_named(self):
        self.assertError(self.api("POST", "/stakeholders", {"role": "SOC"}), 422, "name is required")
        for body, name in (
            ({"name": " "}, "name"),
            ({"name": "SOC\nlead"}, "name"),
            ({"role": "Janitor"}, "role"),
            ({"organization": UNKNOWN}, "organization"),
            ({"stakeholder_type": "Partner"}, "stakeholder_type"),
            ({"tlp_clearance": "white"}, "tlp_clearance"),
            ({"influence": 11}, "influence"),
            ({"interest": "5"}, "interest"),
            ({"interest": True}, "interest"),
            ({"subscriptions": ["Flash intel alert"]}, "subscriptions"),
            ({"subscriptions": {"Pew-pew map": "after-approval"}}, "Pew-pew map"),
            ({"subscriptions": {"Flash intel alert": "weekly"}}, "subscriptions.Flash intel alert"),
            ({"notification_channels": ["nowhere"]}, "nowhere"),
            ({"notification_channels": ["paused"]}, "paused"),
            ({"contacts": [{"type": "Fax", "value": "1"}]}, "contacts.type"),
            ({"contacts": [{"type": "Email"}]}, "contacts"),
            ({"contacts": ["soc@grid.example"]}, "list of objects"),
            ({"contacts": [{"type": "Email", "value": "a@x", "preferred": "yes"}]}, "contacts.preferred"),
            ({"contacts": [{"type": "Email", "value": "a@x", "preferred": True},
                           {"type": "Phone", "value": "1", "preferred": True}]}, "only one"),
            ({"products": ["Flash intel alert"]}, "products cannot be set"),
        ):
            with self.subTest(body):
                self.assertError(self.api("POST", "/stakeholders", {"name": "SOC lead", **body}), 422, name)
        self.assertEqual(self.events, {})

    def test_a_role_without_tagger_cannot_write(self):
        uuid = self.created()["uuid"]
        for method, path, body in (("POST", "/stakeholders", {"name": "Other"}),
                                   ("PATCH", f"/stakeholders/{uuid}", {"notes": "x"}),
                                   ("DELETE", f"/stakeholders/{uuid}", None)):
            with self.subTest(method):
                self.assertError(self.api(method, path, body, key="reader-key"), 403, "perm_tagger")
        self.assertEqual([e.info for e in self.events.values()], ["[zsazsa:stakeholder] SOC lead"])
        self.assertEqual(self.api("GET", f"/stakeholders/{uuid}", key="reader-key").get_json()["notes"], "")


class AutomatedDelivery(Stakeholders):
    """Automated delivery publishes with nobody reviewing, so it takes the
    publish right, as on the form. One that is automated already is kept."""

    def test_it_takes_the_publish_right(self):
        reply = self.api("POST", "/stakeholders", {"name": "SOC lead", "subscriptions": {"Flash intel alert": "automated"}})
        self.assertError(reply, 403, "publish rights")
        self.assertEqual(self.events, {})
        stakeholder = self.created(key="publisher-key", subscriptions={"Flash intel alert": "automated"})
        self.assertEqual(stakeholder["subscriptions"], {"Flash intel alert": "automated"})

    def test_one_already_automated_is_kept_by_a_caller_without_it(self):
        uuid = self.created(key="publisher-key", subscriptions={"Flash intel alert": "automated"})["uuid"]
        changed = self.api("PATCH", f"/stakeholders/{uuid}", {"notes": "Moved desks."}).get_json()
        self.assertEqual(changed["subscriptions"], {"Flash intel alert": "automated"})
        both = {"Flash intel alert": "automated", "Daily threat briefing": "after-approval"}
        self.assertEqual(self.api("PATCH", f"/stakeholders/{uuid}", {"subscriptions": both}).get_json()["subscriptions"],
                         both)
        self.assertError(self.api("PATCH", f"/stakeholders/{uuid}", {"subscriptions": {
            "Flash intel alert": "automated", "Daily threat briefing": "automated"}}), 403, "publish rights")


class RaisingTheClearance(Stakeholders):
    """Every product up to its clearance reaches a stakeholder on each of its
    channels, so a clearance above the one stored, or above amber for a new
    stakeholder, takes the publish right. Through the MCP server too, which
    calls these."""

    def test_it_takes_the_publish_right(self):
        reply = self.api("POST", "/stakeholders", {"name": "SOC lead", "tlp_clearance": "red"})
        self.assertError(reply, 403, "raise a stakeholder's TLP clearance")
        self.assertEqual(self.events, {})
        uuid = self.created(tlp_clearance="green")["uuid"]
        for clearance in ("amber", "red"):
            with self.subTest(clearance):
                self.assertError(self.api("PATCH", f"/stakeholders/{uuid}", {"tlp_clearance": clearance}), 403,
                                 "publish rights")
        self.assertEqual(self.api("GET", f"/stakeholders/{uuid}").get_json()["tlp_clearance"], "green")
        raised = self.api("PATCH", f"/stakeholders/{uuid}", {"tlp_clearance": "red"}, key="publisher-key")
        self.assertEqual(raised.get_json()["tlp_clearance"], "red")

    def test_keeping_or_lowering_it_does_not(self):
        uuid = self.created(key="publisher-key", tlp_clearance="red")["uuid"]
        for clearance in ("red", "amber+strict", "clear"):
            with self.subTest(clearance):
                reply = self.api("PATCH", f"/stakeholders/{uuid}", {"tlp_clearance": clearance, "notes": clearance})
                self.assertEqual(reply.get_json()["tlp_clearance"], clearance)


class Changing(Stakeholders):
    def test_the_fields_given_change_and_the_others_are_kept(self):
        made = self.created(role="SOC", notes="First", subscriptions={"Flash intel alert": "after-approval"})
        reply = self.api("PATCH", f"/stakeholders/{made['uuid']}", {"name": "SOC manager", "influence": 8, "notes": ""})
        self.assertEqual(reply.status_code, 200, reply.get_data(as_text=True))
        changed = reply.get_json()
        self.assertEqual({name: changed[name] for name in ("name", "influence", "notes", "role", "subscriptions")},
                         {"name": "SOC manager", "influence": 8, "notes": "", "role": "SOC",
                          "subscriptions": {"Flash intel alert": "after-approval"}})
        self.assertEqual(self.api("GET", f"/stakeholders/{made['uuid']}").get_json(), changed)
        entry = audit.get_logs(limit=1)[0]
        self.assertEqual((entry["action"], entry["entity_label"], entry["details"]), ("update", "SOC manager", "api"))

    def test_an_empty_change_writes_nothing(self):
        uuid = self.created()["uuid"]
        self.clients.clear()
        self.assertEqual(self.api("PATCH", f"/stakeholders/{uuid}", {}).status_code, 200)
        misp = self.clients[0][1]
        misp.update_object.assert_not_called()
        misp.update_event.assert_not_called()

    def test_a_channel_that_is_switched_off_keeps_its_subscribers(self):
        uuid = self.created(notification_channels=["soc-mail"])["uuid"]
        # Subscribed while it was switched on.
        with mock.patch.object(dispatcher, "notification_channels",
                               return_value=[{**c, "enabled": True} for c in CHANNELS]):
            self.api("PATCH", f"/stakeholders/{uuid}", {"notification_channels": ["soc-mail", "paused"]})
        changed = self.api("PATCH", f"/stakeholders/{uuid}", {"notification_channels": []}).get_json()
        self.assertEqual(changed["notification_channels"], ["paused"])

    def test_a_value_the_stakeholder_has_is_accepted(self):
        uuid = self.created(organization=ORG)["uuid"]
        with mock.patch.object(org_store, "list_organisations", return_value=[]):
            reply = self.api("PATCH", f"/stakeholders/{uuid}", {"organization": ORG, "notes": "Still there."})
            self.assertEqual(reply.status_code, 200, reply.get_data(as_text=True))
            self.assertError(self.api("POST", "/stakeholders", {"name": "Other", "organization": ORG}), 422,
                             "organization")

    def test_only_a_stakeholder_is_found(self):
        pir = self.made("pir")["uuid"]
        for path in (f"/stakeholders/{UNKNOWN}", f"/stakeholders/{pir}", "/stakeholders/1"):
            with self.subTest(path):
                self.assertError(self.api("PATCH", path, {"notes": "x"}), 404)
                self.assertError(self.api("GET", path), 404)


class Deleting(Stakeholders):
    def test_it_is_deleted_and_audited(self):
        uuid = self.created()["uuid"]
        self.assertEqual(self.api("DELETE", f"/stakeholders/{uuid}").status_code, 204)
        self.assertError(self.api("GET", f"/stakeholders/{uuid}"), 404)
        entry = audit.get_logs(limit=1)[0]
        self.assertEqual((entry["action"], entry["entity_label"], entry["details"]), ("delete", "SOC lead", "api"))

    def test_one_that_owns_a_requirement_is_kept(self):
        uuid = self.created()["uuid"]
        self.made("pir", owner_uuid=uuid)
        self.assertError(self.api("DELETE", f"/stakeholders/{uuid}"), 409, "it owns PIR-001")
        self.assertEqual(self.api("GET", f"/stakeholders/{uuid}").get_json()["owns"], ["PIR-001"])


class Listing(Stakeholders):
    def setUp(self):
        super().setUp()
        self.created(name="Board", role="CISO / Leadership", stakeholder_type="Internal")
        self.created(name="Analyst", role="SOC", organization=ORG, subscriptions={"Daily threat briefing": "after-approval"})
        self.created(name="Coordinator", role="SOC")

    def names(self, **query):
        reply = self.api("GET", "/stakeholders", **query)
        self.assertEqual(reply.status_code, 200, reply.get_data(as_text=True))
        return [s["name"] for s in reply.get_json()["stakeholders"]]

    def test_the_filters_and_sort_of_the_page(self):
        self.assertEqual(self.names(), ["Analyst", "Board", "Coordinator"])
        self.assertEqual(self.names(role="SOC", dir="desc", sort="name"), ["Coordinator", "Analyst"])
        self.assertEqual(self.names(type="Internal"), ["Board"])
        self.assertEqual(self.names(organization=ORG), ["Analyst"])
        self.assertEqual(self.names(product="Daily threat briefing"), ["Analyst"])
        self.assertEqual(self.names(sort="role"), ["Board", "Analyst", "Coordinator"])

    def test_pages(self):
        reply = self.api("GET", "/stakeholders", page=2, limit=2).get_json()
        self.assertEqual(([s["name"] for s in reply["stakeholders"]], reply["total"]), (["Coordinator"], 3))

    def test_a_role_a_stakeholder_has_from_before_can_be_filtered_on(self):
        """The page offers each role a stakeholder has, one that is no longer in the list included."""
        with mock.patch.object(api_v1_stakeholders, "STAKEHOLDER_ROLES", [*STAKEHOLDER_ROLES, "Fraud team"]):
            self.created(name="Fraud desk", role="Fraud team")
        self.assertEqual(self.names(role="Fraud team"), ["Fraud desk"])

    def test_a_filter_value_that_does_not_exist_is_refused(self):
        for query in ({"role": "Janitor"}, {"type": "Partner"}, {"product": "Pew-pew map"},
                      {"organization": UNKNOWN}, {"sort": "influence"}):
            with self.subTest(query):
                self.assertError(self.api("GET", "/stakeholders", **query), 422)


class Exporting(Stakeholders):
    def test_the_export_of_the_page_with_the_filters_of_the_list(self):
        self.created(name="Board", role="CISO / Leadership")
        self.created(name="Analyst", role="SOC", organization=ORG)
        reply = self.api("GET", "/stakeholders/markdown", role="SOC")
        self.assertEqual((reply.status_code, reply.mimetype), (200, "text/markdown"))
        text = reply.get_data(as_text=True)
        self.assertIn("## Analyst", text)
        self.assertIn("**Organisation:** Grid operator", text)
        self.assertNotIn("## Board", text)
        self.assertEqual(audit.get_logs(limit=1)[0]["action"], "export")

    def test_one_with_what_it_owns(self):
        uuid = self.created(name="Analyst")["uuid"]
        self.created(name="Board")
        self.made("pir", owner_uuid=uuid)
        reply = self.api("GET", f"/stakeholders/{uuid}/markdown")
        text = reply.get_data(as_text=True)
        self.assertIn("- PIR-001: Who targets the grid?", text)
        self.assertNotIn("## Board", text)
        self.assertError(self.api("GET", f"/stakeholders/{UNKNOWN}/markdown"), 404)


class TheDescription(Stakeholders):
    """openapi_v1.json is written by hand, so it is held to the code here."""

    def setUp(self):
        super().setUp()
        self.spec = api_v1._OPENAPI
        self.schemas = self.spec["components"]["schemas"]

    def properties(self, name):
        schema = self.schemas[name]
        merged = dict(schema.get("properties", {}))
        for part in schema.get("allOf", []):
            merged |= self.properties(part["$ref"].rsplit("/", 1)[-1]) if "$ref" in part else part.get("properties", {})
        return merged

    def test_the_fields_a_caller_sets_and_gets(self):
        self.assertEqual(set(self.properties("StakeholderFields")), set(api_v1_stakeholders._FIELDS))
        self.assertEqual(set(self.properties("Stakeholder")), set(self.created()))

    def test_the_filters_and_choices(self):
        parameters = self.spec["paths"]["/stakeholders"]["get"]["parameters"]
        described = {p["name"]: p["schema"]["enum"] for p in parameters if "enum" in p.get("schema", {})}
        self.assertEqual(described, {"type": STAKEHOLDER_TYPES,
                                     **{name: list(choices) for name, choices in api_v1_stakeholders._SORT.items()}})
        fields = self.properties("StakeholderFields")
        for enum, choices in ((fields["stakeholder_type"]["enum"], STAKEHOLDER_TYPES),
                              (fields["role"]["enum"], ["", *STAKEHOLDER_ROLES]),
                              (fields["tlp_clearance"]["enum"], TLP_LEVELS),
                              (fields["contacts"]["items"]["properties"]["type"]["enum"], CONTACT_TYPES),
                              (fields["subscriptions"]["additionalProperties"]["enum"],
                               misp_store.SUBSCRIPTION_MODES)):
            with self.subTest(enum):
                self.assertEqual(enum, list(choices))

    def test_the_options(self):
        options = self.api("GET", "/stakeholders/options").get_json()
        self.assertEqual(set(self.properties("StakeholderOptions")), set(options))
        # Only the channel that is switched on can be chosen.
        self.assertEqual([c["id"] for c in options["notification_channels"]], ["soc-mail"])
        self.assertEqual(options["organisations"], [{"uuid": ORG, "name": "Grid operator"}])


if __name__ == "__main__":
    unittest.main()
