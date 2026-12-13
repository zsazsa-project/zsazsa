"""Failed MISP writes have to reach the caller.

PyMISP answers a rejected call with a dict holding "errors" instead of raising,
so a delete or an attribute write that silently returned one used to look like a
success: the page flashed "deleted" and the record was still there. Deleting
something that is already gone is the one error worth swallowing.

    python -m unittest tests.test_misp_store_errors
"""

import unittest
from types import SimpleNamespace
from unittest import mock

from pymisp import MISPEvent, PyMISP

from webapp import misp_store

_ERROR = {"errors": (403, {"message": "Could not delete Event."})}
_GONE = {"errors": (404, {"message": "Invalid attribute."})}


class DeleteFailures(unittest.TestCase):
    def setUp(self):
        self.misp = mock.MagicMock()
        # The event each delete is pointed at is a record of the right type, and
        # no stakeholder owns a requirement that would keep it.
        for patcher in (mock.patch.object(misp_store, "_misp", return_value=self.misp),
                        mock.patch.object(misp_store, "_zsazsa_event", return_value=mock.Mock()),
                        mock.patch.object(misp_store, "records_owned_by_stakeholders", return_value={})):
            patcher.start()
            self.addCleanup(patcher.stop)

    def test_a_refused_event_delete_raises(self):
        self.misp.delete_event.return_value = _ERROR
        for delete in (misp_store.delete_pir, misp_store.delete_gir, misp_store.delete_rfi,
                       misp_store.delete_briefing, misp_store.delete_tlr,
                       misp_store.delete_indicator_feed, misp_store.delete_fia,
                       misp_store.delete_vea, misp_store.delete_threat_actor_profile,
                       misp_store.delete_stakeholder):
            with self.subTest(delete=delete.__name__):
                with self.assertRaises(RuntimeError):
                    delete("u" * 36)

    def test_a_successful_event_delete_is_quiet(self):
        self.misp.delete_event.return_value = {"message": "Event deleted."}
        misp_store.delete_pir("u" * 36)

    def test_a_refused_attribute_delete_raises(self):
        self.misp.delete_attribute.return_value = _ERROR
        with self.assertRaises(RuntimeError):
            misp_store.delete_rfi_attachment("a" * 36)

    def test_an_attribute_that_is_already_gone_is_not_an_error(self):
        # Re-submitting a delete, or a concurrent one, should not fail the page.
        self.misp.delete_attribute.return_value = _GONE
        misp_store.delete_rfi_attachment("a" * 36)
        misp_store.delete_fia_attachment("a" * 36)


class UpdatesOfARecordMispCannotRead(unittest.TestCase):
    """A feed or a profile that MISP answers with an error is not made again:
    that was a second feed with a new token, or a second profile with the
    same id that publishing then missed."""

    def test_nothing_is_created(self):
        misp = mock.create_autospec(PyMISP, instance=True)
        misp.get_event.return_value = {"errors": (500, {"message": "Internal error"})}
        uuid = "5f0c7a3e-1b2c-4d5e-8f90-a1b2c3d4e5f6"
        for update, create in ((misp_store.update_indicator_feed, "create_indicator_feed"),
                               (misp_store.update_threat_actor_profile, "create_threat_actor_profile")):
            with self.subTest(update.__name__), mock.patch.object(misp_store, "_misp", return_value=misp), \
                    mock.patch.object(misp_store, create) as made:
                with self.assertRaises(ValueError):
                    update(uuid, {"title": "x", "name": "x"})
                made.assert_not_called()
        misp.add_event.assert_not_called()


class StakeholderDeleteWithoutTheOwners(unittest.TestCase):
    """The PIRs, GIRs and RFIs a stakeholder owns are asked of MISP before it
    goes. A search MISP did not answer read as owning nothing, and the delete
    left those records pointing at a stakeholder that was gone."""

    def test_the_stakeholder_stays(self):
        misp = mock.create_autospec(PyMISP, instance=True)
        misp.search.return_value = {"errors": (500, {"message": "Internal error"})}
        with mock.patch.object(misp_store, "_misp", return_value=misp), \
                mock.patch.object(misp_store, "_zsazsa_event", return_value=SimpleNamespace(uuid="s-1")):
            with self.assertRaises(RuntimeError):
                misp_store.delete_stakeholder("s-1")
        misp.delete_event.assert_not_called()


class UnfinishedCreates(unittest.TestCase):
    """A record whose object or type tag MISP refused is deleted again. It was
    left as an event no page lists, next to the one the retry made."""

    UUID = "5f0c7a3e-1b2c-4d5e-8f90-a1b2c3d4e5f6"

    def setUp(self):
        created = MISPEvent()
        created.uuid, created.id = self.UUID, 42
        self.misp = mock.create_autospec(PyMISP, instance=True)
        self.misp.add_event.return_value = created
        self.misp.delete_event.return_value = {"saved": True}
        for patcher in (mock.patch.object(misp_store, "_misp", return_value=self.misp),
                        mock.patch.object(misp_store, "_reserve_sequence_id", return_value="X-001"),
                        mock.patch.object(misp_store, "_build_scope_tags", return_value=[]),
                        mock.patch.object(misp_store, "galaxy_enrichment", return_value={"victimology": []}),
                        mock.patch.object(misp_store.misp_session, "current_user_email", return_value="a@b.c")):
            patcher.start()
            self.addCleanup(patcher.stop)

    def _creates(self):
        return (
            (misp_store.create_stakeholder, {"name": "Grid ops"}),
            (misp_store.create_pir, {"title": "Ransomware"}),
            (misp_store.create_gir, {"topic": "Phishing"}),
            (misp_store.create_rfi, {"question": "Who?"}),
            (misp_store.create_indicator_feed, {"name": "Blocklist"}),
            (misp_store.create_threat_actor_profile, {"title": "APT"}),
            (misp_store.create_collection_source, {"name": "Vendor blog"}),
            (misp_store.create_tlr, {"title": "Q3"}),
        )

    def test_a_refused_object_deletes_the_event(self):
        self.misp.tag.return_value = {"saved": True}
        self.misp.add_object.return_value = _ERROR
        for create, data in self._creates():
            with self.subTest(create.__name__):
                self.misp.delete_event.reset_mock()
                with self.assertRaises(RuntimeError):
                    create(dict(data))
                self.misp.delete_event.assert_called_once_with(self.UUID)

    def test_a_refused_type_tag_deletes_the_event(self):
        self.misp.tag.return_value = _ERROR
        self.misp.add_tag.return_value = _ERROR
        for create, data in self._creates():
            with self.subTest(create.__name__):
                self.misp.delete_event.reset_mock()
                with self.assertRaises(RuntimeError):
                    create(dict(data))
                self.misp.delete_event.assert_called_once_with(self.UUID)
        self.misp.add_object.assert_not_called()


class PublishedWorkflowState(unittest.TestCase):
    """A published briefing or landscape report is "complete", as an approved
    alert is. The report was tagged "published", which the workflow taxonomy
    has no value for, and both took the old state off before MISP had taken the
    new one, so a refused tag left the event with no state at all."""

    UUID = "5f0c7a3e-1b2c-4d5e-8f90-a1b2c3d4e5f6"

    def _events(self):
        briefing = MISPEvent()
        briefing.add_object(misp_store._briefing_obj({"title": "Daily", "date": "2026-10-26",
                                                      "review_state": "approved"}))
        tlr = MISPEvent()
        tlr.add_object(misp_store._tlr_obj({"tlr_id": "TLR-00009", "review_state": "approved"}))
        for event in (briefing, tlr):
            event.uuid, event.id, event.date = self.UUID, 42, "2026-10-26"
            event.add_tag('workflow:state="ongoing"')
        return ((misp_store.publish_briefing, briefing), (misp_store.publish_tlr, tlr))

    def publish(self, publish, event, tag_reply):
        misp = mock.create_autospec(PyMISP, instance=True)
        misp.tag.return_value = tag_reply
        misp.untag.return_value = {"saved": True}
        misp.publish.return_value = {"saved": True}
        with mock.patch.object(misp_store, "_misp", return_value=misp), \
                mock.patch.object(misp_store, "_zsazsa_event", return_value=event), \
                mock.patch.object(misp_store, "_sync_object_attributes"), \
                mock.patch.object(misp_store.misp_session, "current_user_email", return_value="pub@example.org"):
            self.assertTrue(publish(self.UUID))
        return misp

    def test_the_event_is_complete(self):
        for publish, event in self._events():
            with self.subTest(publish.__name__):
                misp = self.publish(publish, event, {"saved": True})
                misp.tag.assert_called_once_with(event, 'workflow:state="complete"', local=True)
                misp.untag.assert_called_once_with(event, 'workflow:state="ongoing"')

    def test_a_refused_state_keeps_the_old_one(self):
        for publish, event in self._events():
            with self.subTest(publish.__name__), self.assertLogs("analyser.tagger", "ERROR"):
                misp = self.publish(publish, event, _ERROR)
                misp.untag.assert_not_called()


class RefusedProductReport(unittest.TestCase):
    """An edit of an alert, an advisory or a detection request writes its
    report again. The old one was deleted first, so a write MISP refused left
    the product's event without one."""

    def test_the_old_report_stays(self):
        for update, builder, product_id in ((misp_store.update_fia, misp_store._fia_obj, "FIA-00042"),
                                             (misp_store.update_vea, misp_store._vea_obj, "VEA-00042"),
                                             (misp_store.update_der, misp_store._der_obj, "DER-00042")):
            with self.subTest(update.__name__):
                event = MISPEvent()
                event.uuid, event.id, event.date = "5f0c7a3e-1b2c-4d5e-8f90-a1b2c3d4e5f6", 42, "2026-10-26"
                key = product_id.split("-")[0].lower() + "_id"
                event.add_object(builder({key: product_id, "title": "Old"}))
                event.add_event_report(product_id, "# Old").id = 7
                misp = mock.create_autospec(PyMISP, instance=True)
                misp.get_event.return_value = event
                misp.update_event_report.return_value = _ERROR
                misp.add_event_report.return_value = _ERROR
                with mock.patch.object(misp_store, "_misp", return_value=misp), \
                        mock.patch.object(misp_store, "_zsazsa_event", return_value=event), \
                        mock.patch.object(misp_store, "_sync_object_attributes"), \
                        mock.patch.object(misp_store, "_retag_product_sources"), \
                        mock.patch.object(misp_store.misp_session, "current_user_email", return_value="a@b.c"):
                    with self.assertRaises(RuntimeError):
                        update(event.uuid, {"title": "Edited"})
                misp.update_event_report.assert_called_once()
                misp.delete_event_report.assert_not_called()


class RefusedRename(unittest.TestCase):
    """The title of a record's event follows its form. A rename MISP refused
    was dropped without a word, and the save reported as done."""

    def test_the_save_fails(self):
        for update, builder, data in ((misp_store.update_fia, misp_store._fia_obj, {"fia_id": "FIA-00042"}),
                                      (misp_store.update_vea, misp_store._vea_obj, {"vea_id": "VEA-00042"}),
                                      (misp_store.update_der, misp_store._der_obj, {"der_id": "DER-00042"}),
                                      (misp_store.update_rfi, misp_store._rfi_obj, {"rfi_id": "RFI-001"}),
                                      (misp_store.update_pir, misp_store._pir_obj, {"pir_id": "PIR-001"}),
                                      (misp_store.update_tlr, misp_store._tlr_obj, {"tlr_id": "TLR-00009"})):
            with self.subTest(update.__name__):
                event = MISPEvent()
                event.uuid, event.id, event.date = "5f0c7a3e-1b2c-4d5e-8f90-a1b2c3d4e5f6", 42, "2026-10-26"
                event.add_object(builder({"title": "Old", **data}))
                misp = mock.create_autospec(PyMISP, instance=True)
                misp.get_event.return_value = event
                misp.update_event.return_value = _ERROR
                with mock.patch.object(misp_store, "_misp", return_value=misp), \
                        mock.patch.object(misp_store, "_zsazsa_event", return_value=event), \
                        mock.patch.object(misp_store, "_tlr_event", return_value=event), \
                        mock.patch.object(misp_store, "_sync_object_attributes"), \
                        mock.patch.object(misp_store, "_retag_product_sources"), \
                        mock.patch.object(misp_store.misp_session, "current_user_email", return_value="a@b.c"):
                    with self.assertRaisesRegex(RuntimeError, "rename"):
                        update(event.uuid, {"title": "Edited", "question": "Who?", **data})


class SearchOutages(unittest.TestCase):
    """A MISP that does not answer must not look like a query with no matches.

    The per-server loop keeps going when one server fails, which is right for a
    partial outage, but a total one used to come back as an empty result: the
    page said "no indicators match", and a cached feed wrote that empty answer
    to disk and served it for the rest of its interval.
    """

    def _clients(self, *behaviours):
        clients = []
        for i, raising in enumerate(behaviours):
            client = mock.MagicMock()
            if raising:
                client.search.side_effect = ConnectionError("down")
            else:
                client.search.return_value = [
                    {"type": "ip-dst", "value": f"10.0.0.{i}", "timestamp": "1700000000",
                     "to_ids": True, "Event": {"id": "1", "uuid": "e" * 36, "info": "x",
                                               "date": "2026-01-01", "Orgc": {"name": "ORG"}}}]
            clients.append((f"s{i}", f"S{i}", "https://misp.example", client))
        return clients

    def test_it_raises_naming_every_server_and_what_happened(self):
        """The reason is printed on the page, so it says which servers failed
        and how, rather than leaving the analyst to go and read the log."""
        with mock.patch.object(misp_store, "_indicator_feed_clients",
                               return_value=self._clients(True, True)):
            with self.assertRaises(RuntimeError) as caught:
                misp_store.search_indicators({"limit": 10})
        self.assertEqual(str(caught.exception),
                         "S0 could not be reached; S1 could not be reached")

    def test_it_raises_when_nothing_is_configured_at_all(self):
        """The analyst reads this reason on the page, and an install with no
        servers yet is a different problem from one that cannot be reached."""
        with mock.patch.object(misp_store, "_indicator_feed_clients", return_value=[]), \
             mock.patch.object(misp_store, "_feed_server_configs", return_value=[]):
            with self.assertRaises(RuntimeError) as caught:
                misp_store.search_indicators({"limit": 10})
        self.assertIn("no MISP server is configured", str(caught.exception))

    def test_it_says_so_when_the_feed_names_a_server_that_is_gone(self):
        """A saved feed pins the servers it was built from. One of them being
        removed from the configuration is not the same as having none at all,
        and saying so sends the analyst to the feed rather than to the settings."""
        with mock.patch.object(misp_store, "_indicator_feed_clients", return_value=[]), \
             mock.patch.object(misp_store, "_feed_server_configs",
                               return_value=[{"id": "still-here", "url": "u", "api_key": "k"}]):
            with self.assertRaises(RuntimeError) as caught:
                misp_store.search_indicators({"limit": 10}, server_ids=["gone"])
        self.assertIn("none of the MISP servers this feed asks for", str(caught.exception))

    def test_one_server_answering_is_still_an_answer(self):
        with mock.patch.object(misp_store, "_indicator_feed_clients",
                               return_value=self._clients(True, False)):
            rows = misp_store.search_indicators({"limit": 10})
        self.assertEqual([r["value"] for r in rows], ["10.0.0.1"])

    def test_the_count_reports_an_outage_rather_than_zero(self):
        with mock.patch.object(misp_store, "_indicator_feed_clients",
                               return_value=self._clients(True, True)):
            with self.assertRaises(RuntimeError):
                misp_store.count_indicators({"limit": 10})

    def test_a_server_that_refuses_the_search_is_named_too(self):
        """PyMISP answers a revoked key with an errors dict rather than raising,
        which read as a server with nothing to find."""
        refusing = mock.create_autospec(PyMISP, instance=True)
        refusing.search.return_value = {"errors": (403, {"message": "Authentication failed."})}
        with mock.patch.object(misp_store, "_indicator_feed_clients",
                               return_value=[("s0", "S0", "https://misp.example", refusing)]):
            for ask in (misp_store.search_indicators, misp_store.count_indicators):
                with self.subTest(ask.__name__), self.assertLogs("webapp.misp_store", "ERROR"), \
                        self.assertRaises(RuntimeError) as caught:
                    ask({"limit": 10})
                self.assertEqual(str(caught.exception), "S0 refused the search")

    def test_the_count_with_a_tag_filter_asks_no_more_than_a_search_may(self):
        """Each row then comes with its event, the weight MAX_SEARCH_LIMIT is set for."""
        client = mock.create_autospec(PyMISP, instance=True)
        client.search.return_value = []
        with mock.patch.object(misp_store, "_indicator_feed_clients",
                               return_value=[("s0", "S0", "https://misp.example", client)]):
            misp_store.count_indicators({"limit": 10, "tags_include": ["tlp:clear"]})
        self.assertEqual(client.search.call_args.kwargs["limit"], misp_store.MAX_SEARCH_LIMIT)

    def test_a_failed_search_keeps_the_feed_out_of_the_cache(self):
        import tempfile
        from pathlib import Path
        from webapp import feed_cache
        from webapp.routes import indicator_feed
        feed = SimpleNamespace(uuid="f" * 36, id="f" * 36, feed_id="FEED-001", name="n",
                               query={"types": ["ip-dst"], "limit": 5}, tlp="clear",
                               cache_interval="daily", cache_anchor="")
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        with mock.patch.object(misp_store, "search_indicators", side_effect=RuntimeError("down")), \
             mock.patch.object(feed_cache, "_CACHE_DIR", Path(tmp.name)), \
             mock.patch.object(feed_cache, "write") as write:
            body = indicator_feed._feed_export(feed, "txt", {})
        self.assertIsNone(body)
        write.assert_not_called()


if __name__ == "__main__":
    unittest.main()
