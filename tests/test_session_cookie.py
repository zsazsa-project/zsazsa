"""The session cookie is scoped to the path an installation is served under.

    python -m unittest tests.test_session_cookie
"""

import tempfile
import unittest
from pathlib import Path
from unittest import mock

from flask import request, session

import config
from webapp import collection_cache, create_app


class SessionCookiePath(unittest.TestCase):
    def setUp(self):
        tmp = self.enterContext(tempfile.TemporaryDirectory())
        for patch in (
            mock.patch.object(config, "DB_FILE", str(Path(tmp) / "test.db"), create=True),
            mock.patch.object(config, "LOG_FILE", str(Path(tmp) / "test.log"), create=True),
            mock.patch.object(config, "MISP_SESSION_COOKIE_NAME", "MISP-test", create=True),
            mock.patch.object(config, "MISP_SESSION_REDIRECT_TO_LOGIN", False),
            mock.patch("webapp._setup_file_logging"),
            mock.patch.object(collection_cache, "start_worker"),
        ):
            self.enterContext(patch)

    def app(self):
        app = create_app()
        app.testing = True

        @app.route("/_form", methods=["GET", "POST"])
        def _form():
            if request.method == "POST":
                return "posted"
            session["_csrf_token"] = request.script_root + "-token"
            return session["_csrf_token"]

        return app

    def cookie(self, app, prefix=None):
        headers = {"X-Forwarded-Prefix": prefix} if prefix else {}
        response = app.test_client().get("/_form", headers=headers)
        cookies = [c for c in response.headers.getlist("Set-Cookie") if c.startswith("session=")]
        self.assertEqual(len(cookies), 1, response.headers)
        return cookies[0]

    def test_cookie_is_scoped_to_the_forwarded_prefix(self):
        self.assertIn("Path=/zsazsa;", self.cookie(self.app(), "/zsazsa") + ";")
        self.assertIn("Path=/zsazsa-b;", self.cookie(self.app(), "/zsazsa-b") + ";")

    def test_cookie_without_a_prefix_is_scoped_to_the_whole_site(self):
        self.assertIn("Path=/;", self.cookie(self.app()) + ";")

    def test_visiting_the_other_installation_does_not_break_a_post(self):
        """A browser keeps one jar for the address; it sends a cookie to the
        installation whose prefix is within the cookie's path."""
        apps = {"/zsazsa": self.app(), "/zsazsa-b": self.app()}
        jar = {}  # (name, path) -> value

        def request(prefix, method, data=None):
            sent = {n: v for (n, path), v in jar.items()
                    if prefix == path or prefix.startswith(path.rstrip("/") + "/")}
            client = apps[prefix].test_client()
            for name, value in sent.items():
                client.set_cookie(name, value, domain="localhost")
            response = client.open("/_form", method=method, data=data,
                                   headers={"X-Forwarded-Prefix": prefix})
            for header in response.headers.getlist("Set-Cookie"):
                pair, *attrs = [part.strip() for part in header.split(";")]
                name, _, value = pair.partition("=")
                path = next((a[5:] for a in attrs if a.lower().startswith("path=")), "/")
                jar[(name, path)] = value
            return response

        token = request("/zsazsa", "GET").get_data(as_text=True)
        request("/zsazsa-b", "GET")
        self.assertEqual(request("/zsazsa", "POST", {"csrf_token": token}).status_code, 200)
