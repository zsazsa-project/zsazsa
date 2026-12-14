"""Tests for the rate limit on the JSON endpoints and the public feed.

The limit is kept per client address, and the address is the one ProxyFix
took from the proxy, not one the client wrote into a header itself.

    python -m unittest tests.test_rate_limit
"""

import unittest

from flask import Flask
from werkzeug.middleware.proxy_fix import ProxyFix

from webapp import rate_limit


class ClientAddress(unittest.TestCase):
    def setUp(self):
        rate_limit._WINDOWS.clear()
        self.addCleanup(rate_limit._WINDOWS.clear)
        app = Flask(__name__)
        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1)
        app.add_url_rule("/feed", "feed", rate_limit.rate_limited("feed", limit=2, window_s=60)(lambda: "ok"))
        self.client = app.test_client()

    def get(self, forwarded):
        # The proxy appends the address it saw after whatever the client sent.
        return self.client.get("/feed", headers={"X-Forwarded-For": f"{forwarded}, 198.51.100.7"}).status_code

    def test_a_new_forwarded_address_each_time_does_not_reset_the_limit(self):
        """The first entry was the key, so a client that changed it every
        request was never limited."""
        self.assertEqual([self.get(f"10.0.0.{n}") for n in range(3)], [200, 200, 429])

    def test_another_client_behind_the_proxy_has_its_own_limit(self):
        self.get("x")
        self.get("x")
        reply = self.client.get("/feed", headers={"X-Forwarded-For": "203.0.113.9"})
        self.assertEqual(reply.status_code, 200)


if __name__ == "__main__":
    unittest.main()
