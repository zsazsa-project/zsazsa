"""What update_pir, update_gir and update_rfi refuse to lose.

A requirement and an RFI are each one MISP object, and an update writes whatever
the caller hands it: a relation left out of that object is soft-deleted. Three
callers legitimately send only part of the record, so the store has to hold on to
the rest itself. Every rule here was written after the data was already gone.
A scope tag stays while its value is on the record, also when MISP could not
list the galaxy to say which tag that value has.

Stubs _misp and the object writers so it runs offline.

    python -m unittest tests.test_misp_store_requirements
"""

import unittest
from types import SimpleNamespace
from unittest import mock

from pymisp import PyMISP

from webapp import misp_store

UUID = "5f0c7a3e-1b2c-4d5e-8f90-a1b2c3d4e5f6"


def _pir_data(**overrides):
    data = {"pir_id": "PIR-001", "question": "Are our hauliers targeted?",
            "status": "Active", "geographic_scope": ["Belgium"]}
    data.update(overrides)
    return data


def _gir_data(**overrides):
    data = {"gir_id": "GIR-001", "topic": "Ransomware in transport", "status": "Active"}
    data.update(overrides)
    return data


class RequirementScopeItems(unittest.TestCase):
    """Saving the form replaces the scope items; a status change or a Kanban move
    posts none and has to leave them where they are."""

    def setUp(self):
        self.misp = mock.MagicMock()
        self.misp.get_event.return_value = SimpleNamespace(id=7, uuid=UUID)
        patches = [
            mock.patch.object(misp_store, "_misp", return_value=self.misp),
            # The PIR or GIR object, holding no attributes of interest here.
            mock.patch.object(misp_store, "_get_obj",
                              return_value=mock.Mock(**{"get_attributes_by_relation.return_value": []})),
            mock.patch.object(misp_store, "_sync_object_attributes"),
            mock.patch.object(misp_store, "_apply_scope_tags"),
            mock.patch.object(misp_store, "_replace_focus_points"),
        ]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)
        self.replace = misp_store._replace_focus_points

    def test_a_pir_update_without_scope_items_leaves_them_alone(self):
        misp_store.update_pir(UUID, _pir_data())
        self.replace.assert_not_called()

    def test_a_pir_update_with_scope_items_replaces_them(self):
        points = [{"category": "Sector", "value": "Transport"}]
        misp_store.update_pir(UUID, _pir_data(focus_points=points))
        self.replace.assert_called_once_with(UUID, points)

    def test_a_pir_saved_with_no_scope_left_clears_its_items(self):
        """An empty list is a decision the form made, unlike a missing key."""
        misp_store.update_pir(UUID, _pir_data(focus_points=[]))
        self.replace.assert_called_once_with(UUID, [])

    def test_a_gir_update_without_scope_items_leaves_them_alone(self):
        misp_store.update_gir(UUID, _gir_data())
        self.replace.assert_not_called()

    def test_a_gir_update_with_scope_items_replaces_them(self):
        points = [{"category": "Vendor", "value": "Bosch"}]
        misp_store.update_gir(UUID, _gir_data(focus_points=points))
        self.replace.assert_called_once_with(UUID, points)


class ScopeTagsWithoutTheGalaxy(unittest.TestCase):
    """A galaxy MISP could not list is not an empty one: a save in that window
    kept the record's scope values and lost every scope tag."""

    TAGS = ['misp-galaxy:country="belgium"', 'misp-galaxy:sector="Energy"']

    def setUp(self):
        self.misp = mock.create_autospec(PyMISP, instance=True)
        self.misp.search_galaxy_clusters.return_value = {"errors": (403, {"message": "Forbidden"})}
        self.event = SimpleNamespace(id=7, uuid=UUID, tags=[SimpleNamespace(name=t) for t in self.TAGS])
        self.enterContext(mock.patch.object(misp_store, "_misp", return_value=self.misp))
        self.enterContext(mock.patch.dict(misp_store._galaxy_cache, clear=True))

    def apply(self, **scope):
        with self.assertLogs("webapp.misp_store", "WARNING"):
            misp_store._apply_scope_tags(self.misp, UUID, scope, _event=self.event)

    def test_the_tags_of_values_the_record_keeps_stay(self):
        self.apply(geographic_scope=["Belgium"], sectors=["Energy"])
        self.misp.untag.assert_not_called()

    def test_the_tag_of_a_value_taken_off_the_record_goes(self):
        self.apply(geographic_scope=["Belgium"], sectors=[])
        self.misp.untag.assert_called_once_with(UUID, 'misp-galaxy:sector="Energy"')

    def test_the_failed_answer_is_asked_again_next_time(self):
        self.apply(geographic_scope=["Belgium"], sectors=["Energy"])
        self.apply(geographic_scope=["Belgium"], sectors=["Energy"])
        self.assertGreater(self.misp.search_galaxy_clusters.call_count, 4)


class RfiIdentity(unittest.TestCase):
    """The id is what an RFI is called everywhere it appears, and it lives in the
    object like any other field, so an update that omits it deletes it."""

    def setUp(self):
        self.misp = mock.MagicMock()
        self.misp.get_event.return_value = SimpleNamespace(id=7, uuid=UUID)
        stored = {"creator": "koen@example.org", "rfi-id": "RFI-007"}
        patches = [
            mock.patch.object(misp_store, "_misp", return_value=self.misp),
            mock.patch.object(misp_store, "_get_obj", return_value=SimpleNamespace()),
            mock.patch.object(misp_store, "_obj_attr", side_effect=lambda _obj, rel: stored.get(rel, "")),
            mock.patch.object(misp_store, "_sync_object_attributes"),
        ]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)

    def update(self, **data):
        data.setdefault("question", "Which hauliers were hit?")
        misp_store.update_rfi(UUID, data)
        return data, self.misp.update_event.call_args.args[0]["Event"]["info"]

    def test_an_update_that_forgets_the_id_keeps_the_stored_one(self):
        data, info = self.update()
        self.assertEqual(data.get("rfi_id"), "RFI-007")
        self.assertIn("RFI-007", info)

    def test_an_update_that_sends_the_id_uses_it(self):
        data, info = self.update(rfi_id="RFI-009")
        self.assertEqual(data["rfi_id"], "RFI-009")
        self.assertIn("RFI-009", info)

    def test_the_creator_is_carried_over_too(self):
        data, _info = self.update()
        self.assertEqual(data.get("creator"), "koen@example.org")


if __name__ == "__main__":
    unittest.main()
