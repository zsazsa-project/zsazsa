"""A change that was based on an older copy does not undo what was saved since.

Drafting a briefing with AI takes minutes, and a change through the API reads
the product first. What someone else removed, or made TLP:RED, in that time
stays as it was saved.

    python -m unittest tests.test_older_copies
"""

import itertools
import threading
import unittest
from unittest import mock

import config
from tests.test_api_v1_requirements import Requirements
from webapp import analyser_pipeline, job_store, misp_store
from webapp.routes import api, api_v1, api_v1_threat_actor_profiles as profiles_api

SOURCE, OTHER = "a" * 8 + "-0000-4000-8000-" + "a" * 12, "b" * 8 + "-0000-4000-8000-" + "b" * 12


def story(title, content, source=SOURCE, **fields):
    return {"title": title, "content": content, "source_event_uuid": source, "source_id": "scraper", **fields}


class Products(Requirements):
    def setUp(self):
        super().setUp()
        mock.patch.object(misp_store, "PyMISP", side_effect=self.client_for).start()
        self.addCleanup(mock.patch.stopall)


class Briefings(Products):
    def setUp(self):
        super().setUp()
        self.report_ids = itertools.count(1)
        mock.patch.object(job_store, "_command", return_value=None).start()
        mock.patch.object(misp_store, "_retag_product_sources").start()
        self.addCleanup(job_store._memory.clear)

    def client_for(self, url, key, ssl, timeout):
        """MISP that also changes and deletes the reports of an event, where the stories are."""
        misp = super().client_for(url, key, ssl, timeout)

        def add(ref, report):
            return self.events[str(ref)].add_event_report(name=report.name, content=report.content,
                                                          id=next(self.report_ids), distribution=0)

        def update(report, report_id):
            next(r for e in self.events.values() for r in e.event_reports if r.id == report_id).content = report.content
            return {}

        def delete(report_id, hard=False):
            for event in self.events.values():
                event.event_reports[:] = [r for r in event.event_reports if r.id != report_id]
            return {}

        misp.add_event_report.side_effect = add
        misp.update_event_report.side_effect = update
        misp.delete_event_report.side_effect = delete
        return misp

    def briefing(self, *stories, **fields):
        return misp_store.create_briefing({"date": "2026-12-30", "title": "Briefing", "author": "A", "tlp": "amber",
                                           "stories": list(stories), **fields})

    def save(self, uuid, **fields):
        """Save a briefing as an analyst does on the form."""
        now = misp_store.get_briefing(uuid)
        data = {field: getattr(now, field) for field in misp_store.BRIEFING_FIELDS}
        misp_store.update_briefing(uuid, {**data, "stories": [dict(vars(s)) for s in now.stories], **fields})

    def contents(self, uuid):
        return [s.content for s in misp_store.get_briefing(uuid).stories]


class DraftingABriefing(Briefings):
    def draft(self, uuid, meanwhile, with_summary=False):
        """Draft every story with AI, with ``meanwhile`` called while the model writes the first."""
        waiting = [meanwhile]

        def write(*_args):
            if waiting:
                waiting.pop()()
            return "Written by AI.", ""

        with mock.patch.object(api, "_get_event_content_and_scope", return_value=("article", {})), \
             mock.patch.object(api, "_threat_actor_types", return_value=[]), \
             mock.patch("analyser.llm.configured_focus_points", return_value={}), \
             mock.patch("analyser.llm.draft_briefing_story", side_effect=write), \
             mock.patch("analyser.llm.draft_briefing_summary", return_value="A summary of the old text."):
            job = job_store.create_job("briefing-draft")
            api._run_briefing_draft_job(job["id"], uuid, with_summary, "a@example.org")
        return job_store.get_job(job["id"])

    def test_what_was_removed_and_a_stricter_tlp_stay(self):
        uuid = self.briefing(story("One", ""), notes="Named source", escalations="Call the plant")
        self.draft(uuid, lambda: self.save(uuid, notes="", escalations="", tlp="red"))
        now = misp_store.get_briefing(uuid)
        self.assertEqual((now.notes, now.escalations, now.tlp), ("", "", "red"))
        self.assertEqual(self.contents(uuid), ["Written by AI."])

    def test_a_story_removed_changed_or_added_meanwhile_stays_so(self):
        uuid = self.briefing(story("Gone", ""), story("Kept", "", OTHER), story("Changed", "Secret", "c" * 36))
        job = self.draft(uuid, lambda: self.save(uuid, stories=[
            story("Kept", "", OTHER), story("Changed", "No secret", "c" * 36), story("New", "By hand", "d" * 36)]))
        self.assertEqual(self.contents(uuid), ["Written by AI.", "No secret", "By hand"])
        self.assertIn("Drafted 1 of 3", job["message"])

    def test_a_summary_of_stories_that_changed_since_is_not_saved(self):
        uuid = self.briefing(story("Gone", ""), story("Kept", "", OTHER), summary="Earlier")
        self.draft(uuid, lambda: self.save(uuid, stories=[story("Kept", "", OTHER)]), with_summary=True)
        now = misp_store.get_briefing(uuid)
        self.assertEqual((now.summary, now.summary_stale), ("Earlier", True))

    def test_a_summary_someone_wrote_meanwhile_stays(self):
        uuid = self.briefing(story("One", ""), summary="Earlier")
        self.draft(uuid, lambda: self.save(uuid, summary="By hand"), with_summary=True)
        now = misp_store.get_briefing(uuid)
        self.assertEqual((now.summary, now.summary_stale), ("By hand", True))


class TheAnalyserAddsToTheBriefing(Briefings):
    def add(self, uuid, meanwhile):
        """Add a story to the draft as a run does, with ``meanwhile`` called while the model writes the summary."""
        draft = misp_store.get_briefing(uuid)
        with mock.patch.object(analyser_pipeline.llm, "draft_briefing_summary",
                               side_effect=lambda *_: meanwhile() or "A summary of the old text."):
            analyser_pipeline._write_briefing(draft, misp_store.briefing_stories(draft),
                                              [story("New", "Found", OTHER)], [], [])
        return misp_store.get_briefing(uuid)

    def test_a_summary_of_a_story_removed_meanwhile_is_not_saved(self):
        uuid = self.briefing(story("Gone", "Secret"), summary="Earlier")
        now = self.add(uuid, lambda: self.save(uuid, stories=[], notes="Mine"))
        self.assertEqual(([s.title for s in now.stories], now.notes), (["New"], "Mine"))
        self.assertEqual((now.summary, now.summary_stale), ("Earlier", True))

    def test_a_save_right_before_it_writes_is_not_undone(self):
        """It reads the briefing and writes it back in one go, which a save waits for."""
        uuid = self.briefing(story("One", "Text"), notes="Named source")
        saving = threading.Thread(target=lambda: self.save(uuid, notes=""))
        update = misp_store.update_briefing

        def save_first(*args, **kwargs):
            if threading.current_thread() is not saving and not saving.ident:
                saving.start()
                saving.join(0.3)  # done by now, unless it waits
            return update(*args, **kwargs)

        with mock.patch.object(misp_store, "update_briefing", side_effect=save_first):
            self.add(uuid, lambda: None)
            saving.join(10)
        self.assertEqual(misp_store.get_briefing(uuid).notes, "")


class ChangingAProfileThroughTheApi(Products):
    PROFILE = {"title": "Actor", "tlp": "amber", "audience": "SOC", "summary": "Secret", "capabilities": "Some"}

    def change(self, uuid, changes, meanwhile):
        """PATCH the profile, with ``meanwhile`` called after the profile was read."""
        check = profiles_api._refuse_wrong

        def checked(*args):
            check(*args)
            meanwhile()

        with mock.patch.object(config, "API_MAX_TLP", "red", create=True), \
             mock.patch.object(profiles_api, "_refuse_wrong", side_effect=checked), \
             mock.patch.object(api_v1, "_refuse_unless_can_write"), \
             mock.patch.object(profiles_api, "_refuse_unless_can_write"):
            return self.client.patch(f"/api/v1/threat-actor-profiles/{uuid}", json=changes,
                                     headers={"Authorization": "service-key"})

    def save(self, uuid, **fields):
        now = misp_store.get_threat_actor_profile(uuid)
        misp_store.update_threat_actor_profile(
            uuid, {**{field: getattr(now, field) for field in misp_store._TAP_FIELDS}, **fields})

    def test_what_was_removed_and_a_stricter_tlp_stay(self):
        uuid = misp_store.create_threat_actor_profile(dict(self.PROFILE))
        reply = self.change(uuid, {"capabilities": "More"}, lambda: self.save(uuid, summary="", tlp="red"))
        now = misp_store.get_threat_actor_profile(uuid)
        self.assertEqual((now.summary, now.tlp, now.capabilities), ("", "red", "More"), reply.get_data(as_text=True))

    def test_one_the_caller_may_no_longer_see_is_not_changed(self):
        uuid = misp_store.create_threat_actor_profile(dict(self.PROFILE))

        def made_red():
            self.save(uuid, tlp="red")
            config.API_MAX_TLP = "amber"

        self.assertEqual(self.change(uuid, {"capabilities": "More"}, made_red).status_code, 404)
        self.assertEqual(misp_store.get_threat_actor_profile(uuid).capabilities, "Some")

    def test_one_published_meanwhile_is_not_changed(self):
        uuid = misp_store.create_threat_actor_profile(dict(self.PROFILE))
        reply = self.change(uuid, {"capabilities": "More"}, lambda: misp_store.publish_threat_actor_profile(uuid))
        self.assertEqual(reply.status_code, 409)
        self.assertEqual(misp_store.get_threat_actor_profile(uuid).capabilities, "Some")


if __name__ == "__main__":
    unittest.main()
