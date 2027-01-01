"""An advisory that is not saved shows the form again, with the message and what was typed.

The form is then filled from the posted data, where the feedback date is text.
MISP is stubbed.

    python -m unittest tests.test_wizard_refused_save
"""

import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from bs4 import BeautifulSoup
from werkzeug.datastructures import MultiDict

import config
from webapp import audit, collection_cache, create_app, job_store, misp_store, product_log
from webapp.routes import vea

UUID = "99999999-8888-7777-6666-555555555555"


class RefusedAdvisory(unittest.TestCase):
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
            mock.patch.object(misp_store, "list_selectable_pirs", return_value=[]),
            mock.patch.object(misp_store, "fetch_source_events", return_value=[]),
            mock.patch.object(misp_store, "create_vea", side_effect=RuntimeError("MISP said no")),
            mock.patch.object(misp_store, "update_vea", side_effect=RuntimeError("MISP said no")),
        ):
            self.enterContext(patch)
        stored = vea._form_data(MultiDict(), "VEA-7")
        stored.update(title="Advisory", feedback_deadline=None, review_state="draft")
        self.enterContext(mock.patch.object(misp_store, "get_vea",
                                            return_value=SimpleNamespace(uuid=UUID, **stored)))
        app = create_app()
        app.testing = True
        self.client = app.test_client()
        with self.client.session_transaction() as session:
            session["_csrf_token"] = "tok"

    def post(self, path, title="Advisory"):
        return self.client.post(path, data={"csrf_token": "tok", "title": title, "action": "save",
                                            "feedback_deadline": "2027-01-02"})

    def assert_form_again(self, reply, message):
        self.assertEqual(reply.status_code, 200)
        self.assertIn(message, reply.get_data(as_text=True))
        page = BeautifulSoup(reply.data, "html.parser")
        self.assertEqual(page.select_one('[name="feedback_deadline"]')["value"], "2027-01-02")

    def test_refused_edit(self):
        self.assert_form_again(self.post(f"/products/vea/{UUID}/edit"),
                               "Could not update VEA: MISP said no")

    def test_creation_without_cve_or_title(self):
        self.assert_form_again(self.post("/products/vea/new", title=""), "CVE ID or title is required.")


if __name__ == "__main__":
    unittest.main()
