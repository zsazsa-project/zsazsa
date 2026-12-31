"""Publishing an alert from the wizard does what approving it from the detail page does.

There are two ways to publish a flash intel alert: approve it from the detail
page, or save the wizard with the publish action. The second called a helper that
had been renamed out from under it, so it raised NameError after the alert had
already been updated, leaving it marked approved with the MISP event unpublished
and nobody notified.

Once the product is published, a delivery that does not start must not make
the edit form of an alert, an advisory or a detection engineering request say
the save failed and show the form again: the analyst would publish it twice.

Nothing is published for real here: the store and the delivery job are stubbed,
and the publish permission is granted so this exercises the wizard rather than
the gate in front of it. Without that the gate refuses (no MISP session in a
test request) and the test passes or fails depending on whether the developer
running it has single sign-on configured.

    python -m unittest tests.test_flash_intel_publish_paths
"""

import unittest
from types import SimpleNamespace
from unittest import mock

from flask import Flask

from webapp.routes import detection_eng, flash_intel, vea


class WizardPublish(unittest.TestCase):
    def setUp(self):
        app = Flask(__name__)
        app.config["TESTING"] = True
        app.secret_key = "test"
        app.register_blueprint(flash_intel.bp)
        self.client = app.test_client()
        self.uuid = "u" * 36
        self.fia = SimpleNamespace(uuid=self.uuid, fia_id="FIA-00042", audience="SOC",
                                   review_state="draft", tlp="amber")

    def post(self, action, in_misp=True):
        with mock.patch("webapp.misp_session.current_user_can_publish", return_value=True), \
             mock.patch.object(flash_intel.misp_store, "get_fia", return_value=self.fia), \
             mock.patch.object(flash_intel.misp_store, "update_fia") as update, \
             mock.patch.object(flash_intel.misp_store, "publish_fia", return_value=in_misp) as publish, \
             mock.patch.object(flash_intel.misp_store, "fetch_source_events", return_value=[]), \
             mock.patch.object(flash_intel, "_form_data", return_value={"audience": "SOC", "tlp": "amber"}), \
             mock.patch.object(flash_intel, "_start_flash_intel_delivery") as deliver, \
             mock.patch.object(flash_intel.audit, "record"):
            reply = self.client.post(f"/products/flash-intel/{self.uuid}/edit",
                                     data={"action": action})
        return reply, update, publish, deliver

    def test_publishing_from_the_wizard_publishes_the_event_and_starts_delivery(self):
        reply, update, publish, deliver = self.post("publish")
        self.assertEqual(reply.status_code, 302)
        update.assert_called_once()
        publish.assert_called_once_with(self.uuid)
        deliver.assert_called_once_with("FIA-00042", self.uuid, "publish")

    def test_an_event_misp_refused_to_publish_is_reported_and_the_alert_still_goes_out(self):
        """The alert is approved by then: delivery goes ahead, and the analyst
        is told the MISP event is not published."""
        _reply, _update, _publish, deliver = self.post("publish", in_misp=False)
        deliver.assert_called_once()
        with self.client.session_transaction() as session:
            flashed = [message for _category, message in session["_flashes"]]
        self.assertIn(flash_intel.misp_store.MISP_NOT_PUBLISHED, flashed)

    def test_saving_publishes_nothing_and_notifies_nobody(self):
        _reply, update, publish, deliver = self.post("save")
        update.assert_called_once()
        publish.assert_not_called()
        deliver.assert_not_called()


class WizardPublishThatGoesWrongAfterwards(unittest.TestCase):
    """Once MISP has the product published, a delivery that does not start is
    a warning and an audit entry that cannot be written is only logged."""

    UUID = "u" * 36
    FORMS = ((flash_intel, "/products/flash-intel", "fia", "_start_flash_intel_delivery"),
             (vea, "/products/vea", "vea", "_start_vea_delivery"),
             (detection_eng, "/products/detection-eng", "der", "_start_der_delivery"))

    def post(self, module, path, kind, delivery, record=None, deliver=None):
        app = Flask(__name__)
        app.config["TESTING"] = True
        app.secret_key = "test"
        app.register_blueprint(module.bp)
        client = app.test_client()
        uuid = self.UUID
        product = SimpleNamespace(uuid=uuid, audience="SOC", review_state="draft", tlp="amber",
                                  status="New", format="sigma", draft_rule="")
        setattr(product, f"{kind}_id", f"{kind.upper()}-00042")
        with mock.patch("webapp.misp_session.current_user_can_publish", return_value=True), \
             mock.patch.object(module.misp_store, f"get_{kind}", return_value=product), \
             mock.patch.object(module.misp_store, f"update_{kind}"), \
             mock.patch.object(module.misp_store, f"publish_{kind}", return_value=True) as publish, \
             mock.patch.object(module.misp_store, "der_field_errors", return_value=[]), \
             mock.patch.object(module.misp_store, "fetch_source_events", return_value=[]), \
             mock.patch.object(module, "_form_data", return_value={"audience": "SOC", "tlp": "amber"}), \
             mock.patch.object(module, delivery, side_effect=deliver), \
             mock.patch.object(module.audit, "record", side_effect=record), \
             self.assertLogs(level="ERROR"):
            reply = client.post(f"{path}/{uuid}/edit", data={"action": "publish"})
            with client.session_transaction() as session:
                flashed = session.get("_flashes", [])
        publish.assert_called_once_with(uuid)
        return reply, flashed

    def assert_published(self, reply, flashed):
        self.assertEqual(reply.status_code, 302, flashed)
        self.assertTrue(reply.location.endswith(self.UUID), reply.location)
        self.assertFalse(any(text.startswith("Could not") for _category, text in flashed), flashed)
        self.assertTrue(any(category == "success" and "published" in text for category, text in flashed), flashed)

    def test_a_delivery_that_does_not_start_says_to_resend(self):
        for form in self.FORMS:
            with self.subTest(form[2]):
                reply, flashed = self.post(*form, deliver=RuntimeError("Redis is down"))
                self.assert_published(reply, flashed)
                self.assertTrue(any(category == "warning" and "Resend delivers it" in text
                                    for category, text in flashed), flashed)
                self.assertFalse(any("being sent" in text for _category, text in flashed), flashed)

    def test_an_audit_entry_that_cannot_be_written_does_not_undo_the_publish(self):
        def record(action, *args, **kwargs):
            if action == "publish":
                raise RuntimeError("database is locked")

        for form in self.FORMS:
            with self.subTest(form[2]):
                reply, flashed = self.post(*form, record=record)
                self.assert_published(reply, flashed)
                self.assertTrue(any("being sent" in text for _category, text in flashed), flashed)


if __name__ == "__main__":
    unittest.main()
