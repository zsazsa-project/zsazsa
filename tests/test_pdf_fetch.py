"""What WeasyPrint may load while it makes a product PDF: the stylesheet and
data: URIs, nothing else.

An image in a product's Markdown, which an article or a model can put there,
was requested from the server at whatever address it named, an internal one
included. The request is stopped before it leaves; the page still renders.

The app and the records come from test_product_markdown_fields: MISP is
patched; the database, the collection cache and the log are temporary.

    python -m unittest tests.test_pdf_fetch
"""

import os
import sys
import unittest
from unittest import mock
from urllib.error import URLError
from urllib.request import OpenerDirector

sys.path.insert(0, os.path.dirname(__file__))
from test_product_markdown_fields import UUID, App, fia  # noqa: E402

from webapp import branding, misp_store

INTERNAL = "http://169.254.169.254/latest/meta-data/x.png"


class PdfFetch(App):
    def test_an_image_in_the_markdown_is_not_requested(self):
        opened = []
        real_open = OpenerDirector.open

        def spy(opener, request, *args, **kwargs):
            url = getattr(request, "full_url", request)
            if not url.startswith("data:"):
                opened.append(url)
            if not url.startswith(("file:", "data:")):
                raise URLError("no network in the tests")
            return real_open(opener, request, *args, **kwargs)

        record = fia(summary=f"Seen.\n\n![chart]({INTERNAL})")
        with mock.patch.object(misp_store, "get_fia", return_value=record), \
             mock.patch.object(OpenerDirector, "open", spy):
            response = self.client.get(f"/products/flash-intel/{UUID}/pdf")
        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.data.startswith(b"%PDF"))
        self.assertEqual(opened, [branding.pdf_css_url()])

    def test_a_file_outside_the_static_folder_is_not_read(self):
        self.assertTrue(branding._static_file(branding.pdf_css_url()))
        self.assertFalse(branding._static_file("file:///etc/passwd"))
        self.assertFalse(branding._static_file(branding.pdf_css_url().replace("/css/product_pdf.css",
                                                                              "/../../config/__init__.py")))


if __name__ == "__main__":
    unittest.main()
