"""Stakeholders, the organisations they belong to and the users zsazsa recognises.

A stakeholder is a MISP event that PIRs, GIRs and distribution lists point at by
UUID, so an edit must never turn it into a new event. The organisation registry
is a small SQLite table filled from MISP by hand and by every SSO request, and
the stakeholder page and export read both. A product type removed under
Settings > Products is not shown as a subscription, as the edit form does not
offer it. The page puts the scope of the stakeholder's PIRs and GIRs beside the
focus points, and lists its products without zsazsa's prefix, only those
changed since the stakeholder was created. The form asks the
clearance as choices and keeps the subscription modes it does not show. An
organisation stays when MISP cannot list the stakeholders. Where MISP is called it is an autospec
of PyMISP, and the databases are temporary.

    python -m unittest tests.test_stakeholders
"""

import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from bs4 import BeautifulSoup
from flask import render_template
from pymisp import MISPEvent, PyMISP

import config
from webapp import collection_cache, create_app, misp_session, misp_store, org_store, sso_users
from webapp.models import CONTACT_TYPES
from webapp.routes import export, requirements

UUID = "5f0c7a3e-1b2c-4d5e-8f90-a1b2c3d4e5f6"
ORG_UUID = "0b3f6a8e-2c4d-4e5f-9a1b-c2d3e4f5a6b7"


def _event(**data):
    event = MISPEvent()
    event.uuid = UUID
    event.date = "2026-10-01"
    event.add_object(misp_store._stakeholder_obj({"name": "Ada", **data}))
    return event


def _stakeholder(**fields):
    stored = {"uuid": UUID, "id": UUID, "name": "Ada", "role": "SOC", "organization": "",
              "contacts": [], "email": "", "tlp_clearance": "amber", "products": [],
              "product_modes": {}, "notification_channels": [], "notes": "",
              "influence": 5, "interest": 5, "engagement_strategy": "", "stakeholder_type": "Internal",
              "created_at": None, "misp_url": "", "history_url": ""}
    stored.update(fields)
    return SimpleNamespace(**stored)


class TempDatabase(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        patcher = mock.patch.object(config, "DB_FILE", str(Path(tmp.name) / "test.db"), create=True)
        patcher.start()
        self.addCleanup(patcher.stop)
        org_store.init_db()
        sso_users.init_db()


class Contacts(unittest.TestCase):
    def test_a_preferred_phone_number_is_not_the_email_address(self):
        """The distribution card links the address with mailto, and showed the
        phone number when that was the preferred contact."""
        ns = misp_store._stakeholder_ns(_event(contacts=[
            {"type": "Phone", "value": "+32 2 555 01 01", "preferred": True},
            {"type": "Email", "value": "ada@example.org", "preferred": False},
        ]))
        self.assertEqual(ns.email, "ada@example.org")

    def test_the_preferred_address_wins_over_the_first(self):
        ns = misp_store._stakeholder_ns(_event(contacts=[
            {"type": "Email", "value": "first@example.org", "preferred": False},
            {"type": "Email", "value": "ada@example.org", "preferred": True},
        ]))
        self.assertEqual(ns.email, "ada@example.org")

    def test_no_address_at_all(self):
        ns = misp_store._stakeholder_ns(_event(contacts=[{"type": "Teams", "value": "ada", "preferred": True}]))
        self.assertEqual(ns.email, "")


class Roles(unittest.TestCase):
    def test_a_role_an_older_version_spelt_its_own_way_reads_as_the_form_names_it(self):
        """Recipients were matched on the role's proper name, but the list, its
        role filter and the edit form saw "soc" and "SOC" as two roles."""
        for stored, read in (("soc", "SOC"), ("IR", "Incident Response"), ("Board liaison", "Board liaison"), ("", "")):
            with self.subTest(stored):
                self.assertEqual(misp_store._stakeholder_ns(_event(role=stored)).role, read)


class Update(unittest.TestCase):
    def setUp(self):
        self.misp = mock.create_autospec(PyMISP, instance=True)
        patcher = mock.patch.object(misp_store, "_misp", return_value=self.misp)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_a_stakeholder_that_has_gone_is_not_created_again(self):
        """It was, under a new UUID, which left every PIR it owned pointing at nothing."""
        self.misp.get_event.return_value = {"errors": (404, {"message": "Invalid event"})}
        with self.assertRaises(ValueError):
            misp_store.update_stakeholder(UUID, {"name": "Ada"})
        self.misp.add_event.assert_not_called()

    def test_an_event_that_is_not_a_stakeholder_is_left_alone(self):
        other = MISPEvent()
        other.uuid = UUID
        self.misp.get_event.return_value = other
        with self.assertRaises(ValueError):
            misp_store.update_stakeholder(UUID, {"name": "Ada"})
        self.misp.update_object.assert_not_called()
        self.misp.update_event.assert_not_called()


class Delete(unittest.TestCase):
    """A PIR, GIR or RFI keeps its owner by UUID, so a stakeholder who still owns
    one stays."""

    def setUp(self):
        self.misp = mock.create_autospec(PyMISP, instance=True)
        self.misp.get_event.return_value = _event()
        self.misp.delete_event.return_value = {"message": "Event deleted."}
        patcher = mock.patch.object(misp_store, "_misp", return_value=self.misp)
        patcher.start()
        self.addCleanup(patcher.stop)

    def owning(self, pirs=(), girs=(), rfis=()):
        return mock.patch.multiple(misp_store, list_pirs=mock.Mock(return_value=list(pirs)),
                                   list_girs=mock.Mock(return_value=list(girs)),
                                   list_rfis=mock.Mock(return_value=list(rfis)))

    def test_the_records_are_listed_by_owner(self):
        with self.owning(pirs=[SimpleNamespace(owner_uuid=UUID, pir_id="PIR-001"),
                               SimpleNamespace(owner_uuid="", pir_id="PIR-002")],
                         girs=[SimpleNamespace(owner_uuid=UUID, gir_id="GIR-001")],
                         rfis=[SimpleNamespace(owner_uuid="b" * 36, rfi_id="RFI-001")]):
            owned = misp_store.records_owned_by_stakeholders()
        self.assertEqual(owned, {UUID: ["PIR-001", "GIR-001"], "b" * 36: ["RFI-001"]})

    def test_an_owner_is_not_deleted(self):
        for kind, record in (("pirs", SimpleNamespace(owner_uuid=UUID, pir_id="PIR-001")),
                             ("girs", SimpleNamespace(owner_uuid=UUID, gir_id="GIR-001")),
                             ("rfis", SimpleNamespace(owner_uuid=UUID, rfi_id="RFI-001"))):
            with self.subTest(kind), self.owning(**{kind: [record]}), \
                 self.assertRaisesRegex(ValueError, r"owns (PIR|GIR|RFI)-001"):
                misp_store.delete_stakeholder(UUID)
        self.misp.delete_event.assert_not_called()

    def test_an_owner_named_by_its_event_id_is_not_deleted_either(self):
        """MISP finds a stakeholder by its numeric event id too, and owners are
        kept by UUID, so that id got past the check."""
        with self.owning(pirs=[SimpleNamespace(owner_uuid=UUID, pir_id="PIR-001")]), \
             self.assertRaisesRegex(ValueError, "owns PIR-001"):
            misp_store.delete_stakeholder("42")
        self.misp.delete_event.assert_not_called()

    def test_a_stakeholder_who_owns_nothing_is_deleted(self):
        with self.owning(pirs=[SimpleNamespace(owner_uuid="b" * 36, pir_id="PIR-001")]):
            misp_store.delete_stakeholder(UUID)
        self.misp.delete_event.assert_called_once_with(UUID)


class RecentProducts(unittest.TestCase):
    FIA = SimpleNamespace(uuid="f" * 36, fia_id="FIA-00001", title="Wiper on the grid",
                          created_at=None, misp_url="")

    def listed(self, stakeholder, changed):
        """The products listed for ``stakeholder`` when MISP has changed the events
        in ``changed`` since the timestamp it is asked for."""
        events = []
        for uuid in changed:
            event = MISPEvent()
            event.uuid, event.info = uuid, "[zsazsa:fia] Wiper on the grid"
            events.append(event)
        self.misp = mock.create_autospec(PyMISP, instance=True)
        self.misp.search.return_value = events
        with mock.patch.object(misp_store, "_misp", return_value=self.misp), \
             mock.patch.object(misp_store, "list_fias", return_value=[self.FIA]):
            return misp_store.products_for_stakeholder(stakeholder, [], [])

    def test_a_subscription_shows_without_any_requirement(self):
        """Nothing was listed for a stakeholder who owns no PIR or GIR, whatever
        they subscribe to."""
        products = self.listed(_stakeholder(products=["Flash intel alert"]), [self.FIA.uuid])
        self.assertEqual([p.info for p in products], ["[zsazsa:fia] Wiper on the grid"])

    def test_a_new_stakeholder_does_not_start_with_the_products_from_before(self):
        """A stakeholder created today listed every approved alert there ever was."""
        created = datetime(2026, 11, 23)
        self.assertEqual(self.listed(_stakeholder(products=["Flash intel alert"], created_at=created), []), [])
        self.assertEqual(self.misp.search.call_args.kwargs["timestamp"],
                         int(datetime(2026, 11, 23, tzinfo=timezone.utc).timestamp()))

    def test_a_product_changed_since_the_stakeholder_was_created_is_listed(self):
        products = self.listed(_stakeholder(products=["Flash intel alert"], created_at=datetime(2026, 11, 23)),
                               [self.FIA.uuid])
        self.assertEqual([p.uuid for p in products], [self.FIA.uuid])

    def test_nothing_is_asked_of_misp_for_a_stakeholder_with_no_requirement_or_subscription(self):
        self.assertEqual(self.listed(_stakeholder(), []), [])
        self.misp.search.assert_not_called()


class Organisations(TempDatabase):
    def setUp(self):
        super().setUp()
        info = {"uuid": ORG_UUID, "name": "CIRCL", "sector": "CERT", "country": "Luxembourg"}
        patcher = mock.patch.object(org_store, "_misp_lookup", return_value=info)
        self.lookup = patcher.start()
        self.addCleanup(patcher.stop)

    def test_a_uuid_pasted_in_capitals_is_the_organisation_already_registered(self):
        """It got past the duplicate check and failed on the primary key."""
        org_store.add_organisation(ORG_UUID)
        with self.assertRaisesRegex(ValueError, "already registered"):
            org_store.add_organisation(ORG_UUID.upper())

    def test_a_numeric_id_is_refused_before_misp_is_asked(self):
        """MISP finds an organisation by its numeric id too."""
        with self.assertRaisesRegex(ValueError, "not a UUID"):
            org_store.add_organisation("1")
        self.lookup.assert_not_called()

    def test_sync_all_counts_the_ones_misp_no_longer_has(self):
        org_store.add_organisation(ORG_UUID)
        self.lookup.return_value = {"uuid": ORG_UUID, "name": "CIRCL.lu", "sector": "", "country": ""}
        self.assertEqual(org_store.sync_all_organisations(), (1, 0))
        self.assertEqual(org_store.get_organisation(ORG_UUID).name, "CIRCL.lu")
        self.lookup.return_value = None
        self.assertEqual(org_store.sync_all_organisations(), (0, 1))

    def test_an_organisation_linked_to_a_stakeholder_stays(self):
        org_store.add_organisation(ORG_UUID)
        with mock.patch.object(misp_store, "list_stakeholders",
                               return_value=[_stakeholder(organization=ORG_UUID)]), \
             self.assertRaisesRegex(ValueError, "Ada"):
            org_store.delete_organisation(ORG_UUID)
        self.assertIsNotNone(org_store.get_organisation(ORG_UUID))

    def test_an_organisation_stays_when_misp_cannot_list_the_stakeholders(self):
        """An unanswered search read as no stakeholder at all."""
        org_store.add_organisation(ORG_UUID)
        misp = mock.create_autospec(PyMISP, instance=True)
        misp.search.return_value = {"errors": (500, {"message": "Internal error"})}
        with mock.patch.object(misp_store, "_misp", return_value=misp), self.assertRaises(RuntimeError):
            org_store.delete_organisation(ORG_UUID)
        self.assertIsNotNone(org_store.get_organisation(ORG_UUID))


class Sightings(TempDatabase):
    USER = {"email": "analyst@example.org", "id": "7", "Role": {"name": "User"},
            "Organisation": {"name": "CIRCL", "uuid": ORG_UUID}}

    def setUp(self):
        super().setUp()
        self.addCleanup(sso_users._recognised_in.discard, config.DB_FILE)
        self.addCleanup(sso_users._organisations_tried.discard, ORG_UUID)

    def test_the_users_organisation_is_registered(self):
        with mock.patch.object(org_store, "_misp_lookup",
                               return_value={"uuid": ORG_UUID, "name": "CIRCL", "sector": "", "country": ""}):
            sso_users.record_sighting(self.USER)
        self.assertEqual(org_store.get_organisation(ORG_UUID).name, "CIRCL")
        self.assertEqual(sso_users.organisation_uuids_in_use(), {ORG_UUID})

    def test_an_organisation_misp_cannot_find_is_not_asked_for_on_every_request(self):
        """A sighting is recorded before every request, and each one asked MISP
        again and wrote another warning."""
        with mock.patch.object(org_store, "_misp_lookup", return_value=None) as lookup, \
             self.assertLogs(sso_users.logger, "WARNING") as logs:
            for _ in range(3):
                sso_users.record_sighting(self.USER)
        lookup.assert_called_once()
        self.assertEqual(len(logs.records), 1)
        self.assertEqual(sso_users.list_sso_users()[0].organisation, "CIRCL")


class Export(unittest.TestCase):
    def test_the_organisation_is_named(self):
        """The export showed the organisation's UUID."""
        stakeholders = [_stakeholder(organization=ORG_UUID, contacts=[
                            {"type": "Email", "value": "ada@example.org", "preferred": True}]),
                        _stakeholder(uuid="b" * 36, name="Bob")]
        pir = SimpleNamespace(owner_uuid=UUID, pir_id="PIR-001", question="Who targets the grid?")
        with mock.patch.object(org_store, "org_map", return_value={ORG_UUID: "CIRCL"}):
            text = export.stakeholders_markdown(stakeholders, [pir], [])
        self.assertIn("**Organisation:** CIRCL", text)
        self.assertIn("**Contacts:** Email: ada@example.org (preferred)", text)
        self.assertNotIn("**Email:**", text)
        ada, bob = text.split("## Bob")
        self.assertIn("- PIR-001: Who targets the grid?", ada)
        self.assertNotIn("PIR-001", bob)

    def test_a_product_type_no_longer_offered_is_left_out(self):
        stakeholder = _stakeholder(products=["Flash intel alert", "Pew-pew map"])
        with mock.patch.object(config, "PRODUCT_TYPES", ["Flash intel alert"]), \
             mock.patch.object(org_store, "org_map", return_value={}):
            text = export.stakeholders_markdown([stakeholder], [], [])
        self.assertIn("**Products subscribed:** Flash intel alert\n", text)


class _PageClient(TempDatabase):
    def setUp(self):
        super().setUp()
        for patcher in (
            mock.patch.object(config, "LOG_FILE", str(Path(config.DB_FILE).with_name("test.log")), create=True),
            mock.patch.object(config, "MISP_SESSION_COOKIE_NAME", "MISP-test", create=True),
            mock.patch.object(config, "MISP_SESSION_REDIRECT_TO_LOGIN", False),
            mock.patch.object(config, "NOTIFICATION_CHANNELS", []),
            mock.patch.object(collection_cache, "start_worker"),
            mock.patch("webapp.audit.record"),
            mock.patch.multiple(misp_store, list_pirs=mock.Mock(return_value=[]),
                                list_girs=mock.Mock(return_value=[])),
        ):
            patcher.start()
            self.addCleanup(patcher.stop)
        self.client = create_app().test_client()
        with self.client.session_transaction() as session:
            session["_csrf_token"] = "token"

    def post(self, path, **form):
        return self.client.post(path, data={"csrf_token": "token", **form})


class Pages(_PageClient):
    def test_a_blank_name_creates_nothing(self):
        with mock.patch.object(misp_store, "create_stakeholder") as create:
            page = self.post("/stakeholders/new", name="   ")
        create.assert_not_called()
        # The form again, with each contact type in the template for a new contact.
        template = BeautifulSoup(page.get_data(as_text=True), "html.parser").find("template", id="contact-template")
        self.assertEqual([o["value"] for o in template.find_all("option")], CONTACT_TYPES)

    def test_a_stored_contact_offers_each_contact_type(self):
        contact = {"type": "Phone", "value": "+32 2 000 00 00", "preferred": True}
        with mock.patch.object(misp_store, "get_stakeholder", return_value=_stakeholder(contacts=[contact])):
            page = BeautifulSoup(self.client.get(f"/stakeholders/{UUID}/edit").data, "html.parser")
        rows = [row for row in page.select(".contact-row") if row.find_parent("template") is None]
        self.assertEqual(len(rows), 1)
        options = rows[0].find_all("option")
        self.assertEqual([o["value"] for o in options], CONTACT_TYPES)
        self.assertEqual([o["value"] for o in options if o.has_attr("selected")], ["Phone"])

    def test_an_edit_saves_over_the_same_stakeholder(self):
        with mock.patch.object(misp_store, "get_stakeholder", return_value=_stakeholder()), \
             mock.patch.object(misp_store, "update_stakeholder") as update:
            reply = self.post(f"/stakeholders/{UUID}/edit", name=" Ada Lovelace ")
        self.assertEqual(update.call_args.args[0], UUID)
        self.assertEqual(update.call_args.args[1]["name"], "Ada Lovelace")
        self.assertTrue(reply.location.endswith(f"/stakeholders/{UUID}"))

    STAKEHOLDERS = [
        _stakeholder(name="Ada", role="SOC", products=["Flash intel alert", "Vulnerability advisory"]),
        _stakeholder(uuid="b" * 36, id="b" * 36, name="Bob", role="SOC", products=["Flash intel alert"]),
        _stakeholder(uuid="c" * 36, id="c" * 36, name="Cy", role="", stakeholder_type="External"),
    ]

    def listed(self, query=""):
        with mock.patch.object(misp_store, "list_stakeholders", return_value=self.STAKEHOLDERS), \
             mock.patch.object(misp_store, "records_owned_by_stakeholders", return_value={}):
            return BeautifulSoup(self.client.get(f"/stakeholders/{query}").data, "html.parser")

    def names(self, page):
        return [a.get_text() for a in page.select("tbody tr td:first-child a")]

    def test_the_list_counts_types_roles_and_subscriptions(self):
        page = self.listed()
        strip = page.select_one(".list-stats").get_text(" ", strip=True)
        for shown in ("SOC 2", "Unspecified 1", "1 without any", "Flash intel alert 2", "Vulnerability advisory 1"):
            self.assertIn(shown, strip)
        self.assertIn("2 Internal 1 External", page.select_one(".record-kpis").get_text(" ", strip=True))
        self.assertEqual(len(page.select("tbody tr")), 3)

    def test_the_banner_is_the_compact_one(self):
        """The banner took the top of the page before the list: it is now the
        figures and actions on one line and the roles and subscriptions in one
        panel under them, without the sentence on what the page is."""
        page = self.listed()
        hero = page.select_one("section.record-hero")
        self.assertIn("record-hero-compact", hero["class"])
        self.assertIsNone(hero.select_one(".lead-text"))
        panel = hero.select_one(".record-panel.list-stats")
        self.assertEqual([part.select_one(".chart-label").get_text() for part in panel.find_all("div", recursive=False)],
                         ["Roles", "Product subscriptions"])
        chip = panel.select_one("a.subscription")
        self.assertEqual(chip["style"], "--share:100.0%;")

    def test_the_filters_leave_the_count_to_the_banner(self):
        """The bar under the banner said "3 stakeholders" again; it only offers
        Clear, and only once a filter is set."""
        bar = self.listed().select_one("form.stakeholder-filters")
        self.assertNotIn("stakeholder", bar.get_text(" ", strip=True))
        self.assertIsNone(bar.select_one("a.clear"))
        bar = self.listed("?type=Internal").select_one("form.stakeholder-filters")
        self.assertEqual(bar.select_one("a.clear")["href"], "/stakeholders/")

    def test_the_filters_look_like_those_of_the_pirs_girs_and_rfis(self):
        """The same card, so the same small type in the drop-downs."""
        self.assertIn("record-filters", self.listed().select_one("form.stakeholder-filters")["class"])

    def test_a_click_on_a_bar_filters_the_list_and_sets_the_dropdown(self):
        page = self.listed()
        role = page.select_one('.list-stats a.chart-filter[href*="role="]')
        product = page.select_one(".list-stats a.subscription")
        internal = page.select_one(".record-kpis a.stakeholder-type")
        self.assertEqual((role["href"], product["href"], internal["href"]),
                         ("/stakeholders/?role=SOC", "/stakeholders/?product=Flash+intel+alert",
                          "/stakeholders/?type=Internal"))
        for query, field, value, shown in (("?role=SOC", "role", "SOC", ["Ada", "Bob"]),
                                           ("?product=Vulnerability+advisory", "product", "Vulnerability advisory", ["Ada"]),
                                           ("?type=External", "type", "External", ["Cy"])):
            with self.subTest(query):
                filtered = self.listed(query)
                self.assertEqual(self.names(filtered), shown)
                self.assertEqual(filtered.select_one(f'select[name="{field}"] option[selected]')["value"], value)

    def test_a_bar_still_offers_every_choice_and_its_choice_takes_the_filter_off(self):
        """Counted from the list it filters, the bar would only show the one
        choice made, and no other could be picked."""
        page = self.listed("?type=External&role=SOC")
        self.assertEqual(self.names(page), [])
        self.assertIn("2 Internal 0 External", page.select_one(".record-kpis").get_text(" ", strip=True))
        self.assertIn("Unspecified 1", page.select_one(".list-stats").get_text(" ", strip=True))
        page = self.listed("?type=External")
        self.assertIn("2 Internal 1 External", page.select_one(".record-kpis").get_text(" ", strip=True))
        external = page.select(".record-kpis a.stakeholder-type")[1]
        self.assertIn("selected", external["class"])
        self.assertEqual(external["href"], "/stakeholders/")

    def test_a_product_without_a_stored_mode_keeps_the_default(self):
        """The hidden mode field said "None" for it."""
        with mock.patch.object(misp_store, "get_stakeholder", return_value=_stakeholder()):
            page = BeautifulSoup(self.client.get(f"/stakeholders/{UUID}/edit").data, "html.parser")
        modes = {i["value"] for i in page.select('input[name^="mode__"]')}
        self.assertEqual(modes, {misp_store.DEFAULT_SUBSCRIPTION_MODE})

    def test_an_organisation_a_stakeholder_belongs_to_cannot_be_removed(self):
        with mock.patch.object(org_store, "_misp_lookup",
                               return_value={"uuid": ORG_UUID, "name": "CIRCL", "sector": "", "country": ""}):
            org_store.add_organisation(ORG_UUID)
        with mock.patch.object(misp_store, "list_stakeholders",
                               return_value=[_stakeholder(organization=ORG_UUID)]):
            page = BeautifulSoup(self.client.get("/community/organisations").data, "html.parser")
        reason = page.select_one(f"#org-{ORG_UUID} span[title^='Cannot remove']")
        self.assertIn("stakeholder", reason["title"])
        self.assertTrue(reason.button.has_attr("disabled"))

    def test_the_organisation_filter_shows_the_name_and_filters_on_the_uuid(self):
        with mock.patch.object(org_store, "_misp_lookup",
                               return_value={"uuid": ORG_UUID, "name": "CIRCL", "sector": "", "country": ""}):
            org_store.add_organisation(ORG_UUID)
        bob = _stakeholder(uuid="b" * 36, id="b" * 36, name="Bob")
        with mock.patch.object(misp_store, "list_stakeholders", return_value=[_stakeholder(organization=ORG_UUID), bob]), \
             mock.patch.object(misp_store, "records_owned_by_stakeholders", return_value={}):
            page = BeautifulSoup(self.client.get(f"/stakeholders/?organization={ORG_UUID}").data, "html.parser")
        chosen = page.select_one('select[name="organization"] option[selected]')
        self.assertEqual((chosen["value"], chosen.get_text()), (ORG_UUID, "CIRCL"))
        self.assertIn("1 stakeholder shown", page.select_one(".record-kpis").get_text(" ", strip=True))

    def test_the_list_disables_delete_for_an_owner_and_says_why(self):
        bob = _stakeholder(uuid="b" * 36, id="b" * 36, name="Bob")
        with mock.patch.object(misp_store, "list_stakeholders", return_value=[_stakeholder(), bob]), \
             mock.patch.object(misp_store, "records_owned_by_stakeholders",
                               return_value={UUID: ["PIR-001", "RFI-002"]}):
            page = BeautifulSoup(self.client.get("/stakeholders/").data, "html.parser")
        reason = page.select_one("span[title^='Cannot be deleted']")
        self.assertIn("PIR-001, RFI-002", reason["title"])
        self.assertTrue(reason.button.has_attr("disabled"))
        forms = [f["action"] for f in page.select("form[data-submit-confirm]")]
        self.assertEqual(forms, [f"/stakeholders/{'b' * 36}/delete"])

    def test_the_list_counts_the_requirements_owned_and_listed(self):
        """Owned first, then listed in the distribution and owned by someone
        else, whatever the status. A stakeholder with neither is shown in red."""
        bob, cy = "b" * 36, "c" * 36
        pirs = [SimpleNamespace(owner_uuid=UUID, pir_id="PIR-001", status="Active", distribution=[UUID, bob]),
                SimpleNamespace(owner_uuid=cy, pir_id="PIR-002", status="Active", distribution=[UUID]),
                SimpleNamespace(owner_uuid=bob, pir_id="PIR-003", status="Retired", distribution=[UUID])]
        girs = [SimpleNamespace(owner_uuid=UUID, gir_id="GIR-001", status="Active", distribution=[])]
        with mock.patch.object(misp_store, "list_stakeholders", return_value=self.STAKEHOLDERS), \
             mock.patch.multiple(misp_store, list_pirs=mock.Mock(return_value=pirs),
                                 list_girs=mock.Mock(return_value=girs), list_rfis=mock.Mock(return_value=[])):
            page = BeautifulSoup(self.client.get("/stakeholders/").data, "html.parser")
        columns = [th.get_text(strip=True) for th in page.select("thead th")]
        pir, gir = columns.index("PIR"), columns.index("GIR")
        rows = {tr.a.get_text(): tr.find_all("td") for tr in page.select("tbody tr")}
        self.assertEqual({name: (cells[pir].get_text(), cells[gir].get_text()) for name, cells in rows.items()},
                         {"Ada": ("1/2", "1/0"), "Bob": ("1/1", "0/0"), "Cy": ("1/0", "0/0")})
        self.assertEqual([name for name, cells in rows.items() if "text-danger" in cells[gir].span["class"]],
                         ["Bob", "Cy"])
        self.assertNotIn("text-danger", rows["Ada"][pir].span["class"])
        self.assertEqual(rows["Bob"][gir].span["title"], "0 owned; 0 in distribution")

    def test_the_list_counts_what_the_stakeholder_page_lists(self):
        """A PIR under evaluation, implemented or pending counts as much as an
        active one: the list showed 0/0 for a stakeholder whose page listed one
        PIR owned and three followed."""
        other = "c" * 36
        pirs = [SimpleNamespace(owner_uuid=UUID, pir_id="PIR-010", status="Implemented", distribution=[]),
                SimpleNamespace(owner_uuid=other, pir_id="PIR-005", status="Under Evaluation", distribution=[UUID]),
                SimpleNamespace(owner_uuid=other, pir_id="PIR-008", status="Pending", distribution=[UUID]),
                SimpleNamespace(owner_uuid=other, pir_id="PIR-009", status="Under Evaluation", distribution=[UUID])]
        with mock.patch.object(misp_store, "list_stakeholders", return_value=[_stakeholder()]), \
             mock.patch.multiple(misp_store, list_pirs=mock.Mock(return_value=pirs),
                                 list_girs=mock.Mock(return_value=[]), list_rfis=mock.Mock(return_value=[])):
            page = BeautifulSoup(self.client.get("/stakeholders/").data, "html.parser")
        columns = [th.get_text(strip=True) for th in page.select("thead th")]
        self.assertEqual(page.select("tbody tr td")[columns.index("PIR")].get_text(strip=True), "1/3")
        self.assertIn("0 with no PIR or GIR", page.select_one(".record-kpis").get_text(" ", strip=True))

    def test_the_distribution_of_a_requirement_marks_its_owner(self):
        """Whether or not the owner is also a recipient."""
        stakeholders = [_stakeholder(), _stakeholder(uuid="b" * 36, id="b" * 36, name="Bob")]
        for recipients, ribbon in (([UUID], "Recipient"), (["b" * 36], "Not selected")):
            with self.subTest(ribbon), self.client.application.test_request_context():
                distribution = requirements._distribution_entries(recipients, stakeholders)
                page = BeautifulSoup(render_template(
                    "requirements/_distribution_card.html", distribution=distribution, selected_count=1,
                    dist_edit_url="", dist_owner_uuid=UUID), "html.parser")
            owners = [badge.find_parent(class_="dist-card") for badge in page.select(".dist-owner-badge")]
            self.assertEqual([card.select_one(".dist-card-name a").get_text() for card in owners], ["Ada"])
            self.assertEqual(owners[0].select_one(".dist-status-ribbon").get_text(strip=True), ribbon)

    def test_the_page_of_an_owner_disables_delete(self):
        empty = {name: mock.Mock(return_value=[]) for name in (
            "pirs_for_stakeholder", "pirs_distributed_to_stakeholder", "girs_for_stakeholder",
            "girs_distributed_to_stakeholder", "products_for_stakeholder")}
        with mock.patch.object(misp_store, "get_stakeholder", return_value=_stakeholder()), \
             mock.patch.multiple(misp_store, **empty), \
             mock.patch.object(misp_store, "records_owned_by_stakeholders",
                               return_value={UUID: ["RFI-007"]}):
            page = BeautifulSoup(self.client.get(f"/stakeholders/{UUID}").data, "html.parser")
        self.assertIn("RFI-007", page.select_one("span[title^='Cannot be deleted']")["title"])
        self.assertIsNone(page.select_one("form[data-submit-confirm]"))

    def test_a_product_type_no_longer_offered_is_not_shown(self):
        """Removed under Settings > Products, it stayed in the list, its
        counts and its filter, though the edit form no longer offered it."""
        stakeholders = [_stakeholder(products=["Flash intel alert", "Telephone"])]
        empty = {name: mock.Mock(return_value=[]) for name in (
            "pirs_for_stakeholder", "pirs_distributed_to_stakeholder", "girs_for_stakeholder",
            "girs_distributed_to_stakeholder", "products_for_stakeholder")}
        with mock.patch.object(config, "PRODUCT_TYPES", ["Flash intel alert"]), \
             mock.patch.object(misp_store, "list_stakeholders", return_value=stakeholders), \
             mock.patch.object(misp_store, "get_stakeholder", return_value=stakeholders[0]), \
             mock.patch.object(misp_store, "records_owned_by_stakeholders", return_value={}), \
             mock.patch.multiple(misp_store, **empty):
            listed = BeautifulSoup(self.client.get("/stakeholders/").data, "html.parser")
            detail = BeautifulSoup(self.client.get(f"/stakeholders/{UUID}").data, "html.parser")
        self.assertNotIn("Telephone", listed.select_one(".list-stats").get_text(" ", strip=True))
        self.assertNotIn("Telephone", [o.get("value") for o in listed.select('select[name="product"] option')])
        self.assertIn("1 product", listed.select_one("tbody tr").get_text(" ", strip=True))
        self.assertNotIn("Telephone", detail.get_text(" ", strip=True))
        # Still stored, until the stakeholder is saved again.
        self.assertEqual(stakeholders[0].products, ["Flash intel alert", "Telephone"])



def _requirement(kind, number, **scope):
    fields = {attr: scope.get(attr, []) for _label, attr in misp_store.SCOPE_CATEGORIES}
    if kind == "pir":
        return SimpleNamespace(id=f"p{number}", pir_id=f"PIR-0000{number}", question="Who?", priority="Must have",
                               status="Active", **fields)
    return SimpleNamespace(id=f"g{number}", gir_id=f"GIR-0000{number}", topic="Grid", status="Active",
                           review_cycle="Monthly", **fields)


class ScopeAndFocusPoints(_PageClient):
    """The scope of the PIRs and GIRs a stakeholder owns or is listed in, beside
    the focus points, each a link into the scope statistics. The product titles
    leave out the prefix zsazsa files them with in MISP."""

    FOCUS = {"FOCUS_POINTS_GEOGRAPHIES": ["Belgium", "Luxembourg"], "FOCUS_POINTS_THREAT_TYPES": ["Phishing"],
             "FOCUS_POINTS_SECTORS": [], "FOCUS_POINTS_VENDORS": [], "FOCUS_POINTS_TECHNOLOGIES": [],
             "FOCUS_POINTS_THREAT_ACTORS": []}

    def detail(self, owned=(), listed=(), products=()):
        found = {"pirs_for_stakeholder": [r for r in owned if hasattr(r, "pir_id")],
                 "girs_for_stakeholder": [r for r in owned if hasattr(r, "gir_id")],
                 "pirs_distributed_to_stakeholder": [r for r in listed if hasattr(r, "pir_id")],
                 "girs_distributed_to_stakeholder": [r for r in listed if hasattr(r, "gir_id")],
                 "products_for_stakeholder": list(products)}
        with mock.patch.multiple(config, create=True, **self.FOCUS), \
             mock.patch.object(misp_store, "get_stakeholder", return_value=_stakeholder()), \
             mock.patch.object(misp_store, "records_owned_by_stakeholders", return_value={}), \
             mock.patch.multiple(misp_store, **{name: mock.Mock(return_value=value) for name, value in found.items()}):
            response = self.client.get(f"/stakeholders/{UUID}")
        self.assertEqual(response.status_code, 200)
        page = BeautifulSoup(response.data, "html.parser")
        return [h.parent for h in page.select(".card-header") if "Scope items and focus points" in h.get_text()][0]

    def test_the_legend_links_to_the_focus_points_for_a_site_admin_only(self):
        """The Settings page refuses anyone else, so they get the words without a link."""
        for admin in (True, False):
            with self.subTest(admin=admin), \
                 mock.patch.object(misp_session, "current_user_is_admin", return_value=admin):
                legend = self.detail().select_one("p.small")
                self.assertIn("also a focus point.", " ".join(legend.get_text().split()))
                self.assertEqual([a["href"] for a in legend.select("a")],
                                 ["/config?tab=tab-products#products-focus"] if admin else [])

    def chips(self, section, column):
        return {" ".join(a.get_text(" ", strip=True).split()): a for a in section.select(".col-md-6")[column].select("a.overlap-chip")}

    def test_owned_and_listed_scope_items(self):
        section = self.detail(
            owned=[_requirement("pir", 1, geographic_scope=["Belgium", "Europe"],
                                mitre_attack_techniques=["Phishing - T1566"])],
            listed=[_requirement("gir", 2, geographic_scope=["belgium"], vendor=["Fortinet <b>"])])
        chips = self.chips(section, 0)
        self.assertEqual(list(chips), ["Belgium", "Europe", "Phishing - T1566", "Fortinet <b>"])
        belgium = chips["Belgium"]
        self.assertEqual(belgium["title"], "Owned: PIR-00001. Listed in: GIR-00002. Also the focus point Belgium.")
        self.assertEqual([i["class"][1] for i in belgium.find_all("i")], ["fa-bullseye", "fa-user", "fa-envelope"])
        self.assertIn("is-shared", belgium["class"])
        self.assertEqual([i["class"][1] for i in chips["Fortinet <b>"].find_all("i")], ["fa-envelope"])
        self.assertNotIn("is-shared", chips["Europe"]["class"])
        self.assertIn("is-shared", chips["Phishing - T1566"]["class"])
        self.assertEqual(belgium["href"], "/stats/scope#value-geographic_scope-belgium")
        self.assertEqual(chips["Phishing - T1566"]["href"], "/stats/scope#value-mitre_attack_techniques-phishing---t1566")

    def test_a_record_is_named_once_for_a_value_it_has_twice(self):
        section = self.detail(owned=[_requirement("pir", 1, geographic_scope=["Belgium", "belgium"])],
                              listed=[_requirement("gir", 2, geographic_scope=["BELGIUM", "Belgium"])])
        self.assertEqual(self.chips(section, 0)["Belgium"]["title"],
                         "Owned: PIR-00001. Listed in: GIR-00002. Also the focus point Belgium.")

    def test_the_focus_points_beside_them(self):
        section = self.detail(owned=[_requirement("pir", 1, geographic_scope=["belgium"],
                                                  mitre_attack_techniques=["Phishing - T1566"])])
        groups = [g.select_one(".overlap-category").get_text() for g in section.select(".col-md-6")[1].select(".overlap-group")]
        self.assertEqual(groups, ["Geographic scope", "Sector scope", "Threat actors", "Threat types", "Technology", "Vendor"])
        chips = self.chips(section, 1)
        self.assertEqual(list(chips), ["Belgium", "Luxembourg", "Phishing"])
        self.assertEqual([name for name, a in chips.items() if "is-shared" in a["class"]], ["Belgium", "Phishing"])
        self.assertEqual(chips["Luxembourg"]["href"], "/stats/scope?focus=1#value-geographic_scope-luxembourg")
        self.assertEqual(chips["Phishing"]["href"], "/stats/scope?focus=1#value-threat_types-phishing")

    def test_no_scope_items(self):
        section = self.detail()
        self.assertIn("The PIRs and GIRs of Ada have no scope items yet.", section.get_text(" ", strip=True))
        self.assertEqual(list(self.chips(section, 1)), ["Belgium", "Luxembourg", "Phishing"])

    def test_the_product_titles_leave_out_the_prefix(self):
        products = [SimpleNamespace(info="[zsazsa:briefing] Daily threat briefing 2026-11-13", uuid="b" * 36,
                                    product_type="Daily threat briefing", date="2026-11-13", misp_url=""),
                    SimpleNamespace(info="[zsazsa:threat-actor-profile] TAP-00001: Turla", uuid="c" * 36,
                                    product_type="Threat actor profile", date="2026-11-12", misp_url=""),
                    SimpleNamespace(info="Ransomware on the grid [zsazsa:x]", uuid="d" * 36,
                                    product_type="", date="2026-11-11", misp_url="")]
        page = self.detail(products=products).find_parent("div", class_="col-lg-8")
        titles = [s.get_text() for s in page.select(".req-text")][-3:]
        self.assertEqual(titles, ["Daily threat briefing 2026-11-13", "TAP-00001: Turla",
                                  "Ransomware on the grid [zsazsa:x]"])



class RecordPages(_PageClient):
    """The list is one table under a banner with its figures. A stakeholder's
    page shows every product type with its icon, ticked when subscribed, its
    recent products by type name, and offers a new PIR and a new GIR."""

    def detail(self, stakeholder, products=(), owned=None):
        found = {"pirs_for_stakeholder": [], "girs_for_stakeholder": [], "pirs_distributed_to_stakeholder": [],
                 "girs_distributed_to_stakeholder": [], "products_for_stakeholder": list(products)}
        with mock.patch.object(config, "PRODUCT_TYPES", ["Flash intel alert", "Hunt support", "Campaign profile"]), \
             mock.patch.object(misp_store, "get_stakeholder", return_value=stakeholder), \
             mock.patch.object(misp_store, "records_owned_by_stakeholders", return_value=owned or {}), \
             mock.patch.multiple(misp_store, **{name: mock.Mock(return_value=value) for name, value in found.items()}):
            response = self.client.get(f"/stakeholders/{UUID}")
        self.assertEqual(response.status_code, 200)
        return BeautifulSoup(response.data, "html.parser")

    def test_every_product_type_with_its_icon(self):
        page = self.detail(_stakeholder(products=["Hunt support"], product_modes={"Hunt support": "automated"}))
        items = {i.select_one("span").get_text(): i for i in page.select(".sub-item")}
        self.assertEqual(list(items), ["Flash intel alert", "Hunt support", "Campaign profile"])
        self.assertEqual({name: i.i["class"][1] for name, i in items.items()},
                         {"Flash intel alert": "fa-bolt", "Hunt support": "fa-binoculars", "Campaign profile": "fa-chess-knight"})
        self.assertEqual([name for name, i in items.items() if "off" not in i["class"]], ["Hunt support"])
        self.assertIn("automated", items["Hunt support"].get_text())
        self.assertIn("1 / 3 product types subscribed", page.select_one(".record-kpis").get_text(" ", strip=True))

    def test_a_new_pir_or_gir_for_the_stakeholder(self):
        page = self.detail(_stakeholder())
        links = {a.get_text(strip=True): a["href"] for a in page.select(".card-header a")}
        self.assertEqual(links["Add a PIR"], f"/pirs/new?from_stakeholder={UUID}")
        self.assertEqual(links["Add a GIR"], f"/girs/new?from_stakeholder={UUID}")
        text = page.get_text(" ", strip=True)
        self.assertIn("Ada owns no PIR or GIR yet.", text)
        self.assertIn("Ada is in no distribution yet.", text)

    def test_the_banner_and_no_breadcrumbs(self):
        page = self.detail(_stakeholder(influence=8, interest=3, tlp_clearance="red"))
        hero = page.select_one(".record-hero")
        self.assertIn("record-hero-compact", hero["class"])
        self.assertIn("record-hero-detail", hero["class"])
        body = hero.select_one(".hero-body")
        self.assertEqual([c["class"][0] for c in body.find_all(recursive=False)], ["hero-main", "hero-actions"])
        self.assertEqual([b.get_text(strip=True) for b in body.select(".hero-actions .btn")], ["Edit", "Delete"])
        self.assertEqual(hero.select_one(".positioning a")["href"], "/stakeholders/matrix")
        self.assertEqual(hero.h1.get_text(), "Ada")
        self.assertIn("TLP:RED", hero.select_one(".clearance").get_text())
        self.assertEqual(hero.select_one(".matrix .here").get_text(), "Keep satisfied")
        self.assertIsNone(page.select_one(".breadcrumb"))

    def test_recent_products_by_type_name(self):
        product = SimpleNamespace(info="[zsazsa:fia] Grid", uuid="f" * 36, product_type="flash-intel",
                                  date="2026-11-13", misp_url="")
        line = self.detail(_stakeholder(), products=[product]).select_one(".product-line")
        self.assertEqual(line.select_one(".type").get_text(), "Flash intel alert")
        self.assertIn("fa-bolt", line.i["class"])
        self.assertEqual(line["href"], f"/products/flash-intel/{'f' * 36}")

    def test_the_list_is_one_table_under_its_figures(self):
        stakeholders = [_stakeholder(tlp_clearance="red", products=["Flash intel alert"]),
                        _stakeholder(uuid="b" * 36, id="b" * 36, name="Bob", stakeholder_type="External")]
        pirs = [SimpleNamespace(owner_uuid=UUID, pir_id="PIR-001", status="Active", distribution=[])]
        with mock.patch.object(misp_store, "list_stakeholders", return_value=stakeholders), \
             mock.patch.object(misp_store, "records_owned_by_stakeholders", return_value={}), \
             mock.patch.multiple(misp_store, list_pirs=mock.Mock(return_value=pirs)):
            page = BeautifulSoup(self.client.get("/stakeholders/").data, "html.parser")
        kpis = page.select_one(".record-kpis").get_text(" ", strip=True)
        for shown in ("2 stakeholders", "1 without a subscription", "1 cleared for TLP:RED", "1 with no PIR or GIR"):
            self.assertIn(shown, kpis)
        self.assertEqual([tr.a.get_text() for tr in page.select("table tbody tr")], ["Ada", "Bob"])
        self.assertEqual(len(page.select("tbody tr .product-ticks i.on")), 1)
        kinds = [(tr.a.get_text(), tr.select_one(".who i")["class"]) for tr in page.select("tbody tr")]
        self.assertEqual(kinds, [("Ada", ["fas", "fa-building", "ms-1", "stakeholder-internal"]),
                                 ("Bob", ["fas", "fa-globe", "ms-1", "stakeholder-external"])])


class FormPage(_PageClient):
    """The form lists its sections as steps and asks the clearance and the
    subscriptions as choices, posting the same fields the drop-down and the
    checklist did."""

    def form(self, stakeholder=None):
        with mock.patch.object(config, "PRODUCT_TYPES", ["Flash intel alert", "Hunt support"]), \
             mock.patch.object(misp_store, "get_stakeholder", return_value=stakeholder):
            path = f"/stakeholders/{UUID}/edit" if stakeholder else "/stakeholders/new"
            response = self.client.get(path)
        self.assertEqual(response.status_code, 200)
        return BeautifulSoup(response.data, "html.parser")

    def clearance(self, page):
        return [box["value"] for box in page.select('input[name="tlp_clearance"][checked]')]

    def test_a_new_stakeholder_is_cleared_for_amber(self):
        self.assertEqual(self.clearance(self.form()), ["amber"])

    def test_an_edit_keeps_the_stored_clearance(self):
        self.assertEqual(self.clearance(self.form(_stakeholder(tlp_clearance="red"))), ["red"])

    def test_only_a_publisher_is_offered_a_higher_clearance(self):
        with mock.patch("webapp.misp_session.current_user_can_publish", return_value=False):
            page = self.form(_stakeholder(tlp_clearance="green"))
        offered = [box["value"] for box in page.select('input[name="tlp_clearance"]:not([disabled])')]
        self.assertEqual(offered, ["clear", "green"])
        self.assertIn("Only users with MISP publish rights can raise it.", page.get_text())
        with mock.patch("webapp.misp_session.current_user_can_publish", return_value=True):
            page = self.form(_stakeholder(tlp_clearance="green"))
        self.assertEqual(page.select('input[name="tlp_clearance"][disabled]'), [])

    def test_a_clearance_no_longer_offered_falls_back_to_the_first(self):
        self.assertEqual(self.clearance(self.form(_stakeholder(tlp_clearance="white"))), ["clear"])

    def test_a_product_tile_keeps_its_stored_mode(self):
        page = self.form(_stakeholder(products=["Hunt support"], product_modes={"Hunt support": "automated"}))
        tile = page.find("input", attrs={"name": "products", "value": "Hunt support"}).find_parent("label")
        self.assertTrue(tile.find("input", attrs={"name": "products"}).has_attr("checked"))
        self.assertEqual(tile.find("input", attrs={"name": "mode__Hunt support"})["value"], "automated")
        self.assertIsNotNone(tile.select_one(".tile-icon i.fa-binoculars"))
        toggle = page.select_one("[data-toggle-all]")["data-toggle-all"]
        self.assertEqual(len(page.select(toggle)), 2)

    def test_every_step_names_a_section(self):
        page = self.form()
        steps = [a["href"] for a in page.select(".form-steps a")]
        self.assertEqual(steps, ["#" + card["id"] for card in page.select(".form-step")])
        self.assertIsNotNone(page.select_one("#sh-matrix .pin"))
        self.assertIn("record-hero-compact", page.select_one("section.record-hero")["class"])


if __name__ == "__main__":
    unittest.main()
