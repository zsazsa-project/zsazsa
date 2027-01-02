"""A form opened before someone else saved does not put the older text back.

The form of a daily briefing or a threat actor profile posts every field. Saved
after a newer change, it undid that change: text that was removed came back and
a stricter TLP was lowered. Such a save is refused, and the analyst keeps what
they typed.

    python -m unittest tests.test_outdated_form
"""

import unittest
from unittest import mock

from bs4 import BeautifulSoup

import config
from tests.test_older_copies import OTHER, Briefings, Products, story
from webapp import audit, misp_store


class Forms:
    """Opens the edit form at ``self.path`` and posts it, as a browser does."""

    def setUp(self):
        super().setUp()
        self.record = mock.patch.object(audit, "record").start()
        mock.patch.object(config, "MISP_SESSION_COOKIE_NAME", "MISP-test", create=True).start()
        for name in ("list_pirs", "list_indicator_feeds"):
            mock.patch.object(misp_store, name, return_value=[]).start()
        with self.client.session_transaction() as session:
            session["_csrf_token"] = "tok"

    @staticmethod
    def fields_of(reply):
        """What the browser would post for the edit form on this page."""
        page = BeautifulSoup(reply.get_data(as_text=True), "html.parser")
        form = next(f for f in page.select('form[method="post"]') if f.select_one('[name="title"]'))
        fields = {}
        for box in form.select("input[name], textarea[name], select[name]"):
            if box.name == "textarea":
                values = [box.text.removeprefix("\n")]
            elif box.name == "select":
                values = [o.get("value", o.text) for o in box.select("option[selected]") or box.select("option")[:1]]
            elif box.get("type") in ("checkbox", "radio") and not box.has_attr("checked"):
                continue
            else:
                values = [box.get("value", "")]
            fields.setdefault(box["name"], []).extend(values)
        return fields

    def open(self, uuid):
        reply = self.client.get(f"{self.path}/{uuid}/edit")
        self.assertEqual(reply.status_code, 200)
        return self.fields_of(reply)

    def post(self, uuid, fields, **typed):
        return self.client.post(f"{self.path}/{uuid}/edit", data={**fields, "csrf_token": "tok", **typed})

    def assertRefused(self, reply, **typed):
        """Not saved, said so with a way to the newer text, and nothing typed is lost."""
        self.assertEqual(reply.status_code, 409)
        alert = BeautifulSoup(reply.get_data(as_text=True), "html.parser").select_one("#outdated-form")
        self.assertIn("not saved", alert.text)
        self.assertEqual(alert.select_one("a")["target"], "_blank")
        self.record.assert_not_called()
        shown = self.fields_of(reply)
        for name, value in typed.items():
            self.assertEqual(shown[name], [value], name)
        return shown


class ABriefing(Forms, Briefings):
    path = "/briefing"

    def test_a_form_from_before_a_newer_save_is_refused(self):
        uuid = self.briefing(story("One", "Secret"), notes="Named source")
        form = self.open(uuid)
        self.save(uuid, notes="", tlp="red", stories=[story("One", "No secret")])
        typed = {"title": "Mine", "story_1_title": "My story"}
        shown = self.assertRefused(self.post(uuid, form, **typed), **typed)
        # Saving the same form once more does not get round it.
        self.assertRefused(self.post(uuid, shown), **typed)
        now = misp_store.get_briefing(uuid)
        self.assertEqual((now.title, now.notes, now.tlp), ("Briefing", "", "red"))
        self.assertEqual(self.contents(uuid), ["No secret"])

    def test_a_change_to_a_story_alone_counts(self):
        uuid = self.briefing(story("One", "Secret"))
        form = self.open(uuid)
        self.save(uuid, stories=[story("One", "")])
        self.assertRefused(self.post(uuid, form))
        self.assertEqual(self.contents(uuid), [""])

    def test_a_form_that_is_up_to_date_is_saved_each_time(self):
        uuid = self.briefing(story("One", "Text"), notes="Note: a\nb", sectors=["Energy"])
        for title in ("First", "Second"):
            self.assertEqual(self.post(uuid, self.open(uuid), title=title).status_code, 302)
            self.assertEqual(misp_store.get_briefing(uuid).title, title)

    def test_what_the_form_does_not_hold_may_change(self):
        uuid = self.briefing(story("One", "Text"))
        form = self.open(uuid)
        seen = [{"title": "Left out", "source_event_uuid": OTHER, "source_id": "scraper"}]
        misp_store.change_briefing(uuid, lambda data: data.update(also_seen=seen))
        self.assertEqual(self.post(uuid, form, title="Mine").status_code, 302)
        now = misp_store.get_briefing(uuid)
        self.assertEqual((now.title, now.also_seen), ("Mine", seen))

    def test_a_form_with_stories_added_from_data_collection_is_refused_too(self):
        uuid = self.briefing(story("One", "Secret"))
        added = {**story("New", "", OTHER), "source_tlp": "clear"}
        with mock.patch("webapp.routes.daily_briefing._seed_stories", return_value=[added]):
            form = self.fields_of(self.client.post(f"{self.path}/{uuid}/add-stories", data={"csrf_token": "tok"}))
        self.assertEqual(form["story_2_title"], ["New"])
        self.assertEqual(self.post(uuid, form).status_code, 302)
        self.record.reset_mock()
        self.assertRefused(self.post(uuid, form), story_2_title="New")

    def test_a_save_misp_refused_halfway_can_be_done_again(self):
        """What it did store is the analyst's own, not someone else's change."""
        uuid = self.briefing(story("One", "Text"))
        with mock.patch.object(misp_store, "_replace_reports", side_effect=RuntimeError("MISP is busy")):
            reply = self.post(uuid, self.open(uuid), title="Mine")
        self.assertEqual(reply.status_code, 200)
        form = self.fields_of(reply)
        self.assertEqual(form["title"], ["Mine"])
        self.assertEqual(self.post(uuid, form).status_code, 302)

    def test_a_save_that_may_be_half_stored_does_not_blame_someone_else(self):
        """MISP went away while it was saving, and was still gone when the error
        was shown: what is stored can be the analyst's own, or someone else's."""
        uuid = self.briefing(story("One", "Text"), notes="Named source")
        form = self.open(uuid)
        stored = misp_store.get_briefing(uuid)
        with mock.patch.object(misp_store, "_replace_reports", side_effect=ConnectionError("gone")), \
             mock.patch.object(misp_store, "get_briefing", side_effect=[stored, ConnectionError("gone")]):
            form = self.fields_of(self.post(uuid, form, title="Mine"))
        for meanwhile in (lambda: None, lambda: self.save(uuid, notes="")):
            meanwhile()
            reply = self.post(uuid, form)
            form = self.assertRefused(reply, title="Mine")
            alert = BeautifulSoup(reply.get_data(as_text=True), "html.parser").select_one("#outdated-form").text
            self.assertIn("earlier save from this form", alert)
            self.assertIn("or someone else", alert)
        self.assertEqual(misp_store.get_briefing(uuid).notes, "")

    def test_a_save_misp_took_nothing_of_can_be_done_again(self):
        uuid = self.briefing(story("One", "Text"))
        form = self.open(uuid)
        stored = misp_store.get_briefing(uuid)
        with mock.patch.object(misp_store, "_sync_object_attributes", side_effect=ConnectionError("gone")), \
             mock.patch.object(misp_store, "get_briefing", side_effect=[stored, ConnectionError("gone")]):
            form = self.fields_of(self.post(uuid, form, title="Mine"))
        self.assertEqual(self.post(uuid, form).status_code, 302)


class AThreatActorProfile(Forms, Products):
    path = "/products/threat-actor-profile"

    def setUp(self):
        super().setUp()
        self.uuid = misp_store.create_threat_actor_profile(
            {"title": "Actor", "tlp": "amber", "audience": "SOC", "summary": "Secret", "review_date": "2027-02-01",
             "external_references": ["https://a.example", "https://b.example"]})

    def test_a_form_from_before_a_newer_save_is_refused(self):
        form = self.open(self.uuid)
        misp_store.change_threat_actor_profile(self.uuid, {"summary": "", "tlp": "red"})
        # A save turned down for its fields does not make the form a newer one.
        shown = self.fields_of(self.post(self.uuid, form, title="", motivation="Mine"))
        typed = {"title": "My title", "motivation": "Mine"}
        shown = self.assertRefused(self.post(self.uuid, shown, **typed), **typed)
        self.assertRefused(self.post(self.uuid, shown), **typed)
        now = misp_store.get_threat_actor_profile(self.uuid)
        self.assertEqual((now.title, now.summary, now.tlp), ("Actor", "", "red"))

    def test_a_form_that_is_up_to_date_is_saved_each_time(self):
        for title in ("First", "Second"):
            self.assertEqual(self.post(self.uuid, self.open(self.uuid), title=title).status_code, 302)
            self.assertEqual(misp_store.get_threat_actor_profile(self.uuid).title, title)

    def test_a_save_misp_refused_halfway_can_be_done_again(self):
        with mock.patch.object(misp_store, "_sync_tlp_tag", side_effect=RuntimeError("MISP is busy")):
            reply = self.post(self.uuid, self.open(self.uuid), title="Mine")
        self.assertEqual(reply.status_code, 200)
        self.assertEqual(self.post(self.uuid, self.fields_of(reply)).status_code, 302)
        self.assertEqual(misp_store.get_threat_actor_profile(self.uuid).title, "Mine")

    def test_a_save_that_may_be_half_stored_does_not_blame_someone_else(self):
        form = self.open(self.uuid)
        stored = misp_store.get_threat_actor_profile(self.uuid)
        with mock.patch.object(misp_store, "_sync_tlp_tag", side_effect=ConnectionError("gone")), \
             mock.patch.object(misp_store, "get_threat_actor_profile", side_effect=[stored, ConnectionError("gone")]):
            form = self.fields_of(self.post(self.uuid, form, title="Mine"))
        form = self.fields_of(self.post(self.uuid, form, title=""))
        reply = self.post(self.uuid, form, title="Mine")
        self.assertRefused(reply, title="Mine")
        self.assertIn("earlier save from this form", reply.get_data(as_text=True))


if __name__ == "__main__":
    unittest.main()
