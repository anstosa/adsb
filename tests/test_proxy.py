"""Opt-in HTTP regressions against the deployed nginx proxy."""

import http.client
import json
import os
import re
import struct
import unittest
from urllib.parse import urlsplit


# require an explicit origin before making live HTTP requests
@unittest.skipUnless(os.environ.get("ADSB_PROXY_TEST_URL"), "set ADSB_PROXY_TEST_URL for live proxy checks")
class ProxyTests(unittest.TestCase):
    # read one public map resource without authentication or settings writes
    def map_resource(self, path, *, content_type=None):
        origin = urlsplit(os.environ["ADSB_PROXY_TEST_URL"])
        connection_type = {"http": http.client.HTTPConnection, "https": http.client.HTTPSConnection}[origin.scheme]
        connection = connection_type(origin.hostname, origin.port, timeout=10)
        try:
            connection.request("GET", path)
            response = connection.getresponse()
            self.assertEqual(response.status, 200)
            # verify MIME routing when the resource contract requires it
            if content_type is not None:
                self.assertEqual(response.getheader("Content-Type"), content_type)
            return response.read().decode("utf-8")
        finally:
            connection.close()

    # preserve local receiver data while serving the experimental map by default
    def test_experimental_map_keeps_local_configuration_and_receiver_data(self):
        html = self.map_resource("/map/")
        self.assertRegex(html, r"ui2_[a-f0-9]{32}\.js")
        self.assertRegex(html, r"ui2_[a-f0-9]{32}\.css")
        self.assertRegex(html, r"let databaseFolder = ['\"]db-3\.14\.1715['\"];?")
        early_asset = re.search(r"early_[a-f0-9]{32}\.js", html)
        self.assertIsNotNone(early_asset)
        early = self.map_resource("/map/" + early_asset.group())
        self.assertIn("let aggregator = false;", early)
        self.assertNotIn("let aggregator = true;", early)
        config = self.map_resource("/map/config.js")
        self.assertIn("loStore['ui2_optin'] ??= 'true';", config)
        self.assertIn("loStore['webgl'] ??= 'false';", config)
        self.assertIn("Ballydídean Farm Sanctuary ADS-B", config)
        self.assertIn('<link rel="icon" type="image/svg+xml" href="favicon.svg?v=goose-photo-trace">', html)
        favicon = self.map_resource("/map/favicon.svg")
        self.assertIn("#C8B744", favicon)
        self.assertIn("#7C5174", favicon)
        self.assertIn("traced silhouette of a goose in flight pointing upper right", favicon)
        self.assertIn('<path fill="#C8B744"', favicon)
        self.assertNotIn('fill="none"', favicon)
        self.assertIsInstance(json.loads(self.map_resource("/map/data/receiver.json")), dict)
        self.assertIsInstance(json.loads(self.map_resource("/map/data/aircraft.json"))["aircraft"], list)

    # expose the same sanctuary icon through both public proxy routes
    def test_admin_favicon_matches_the_map_favicon(self):
        map_icon = self.map_resource("/map/favicon.svg", content_type="image/svg+xml")
        admin_icon = self.map_resource("/favicon.svg", content_type="image/svg+xml")
        self.assertEqual(map_icon, admin_icon)
        self.assertIn('<path fill="#C8B744"', admin_icon)

    # route public join icons through nginx without an admin session
    def test_notification_icons_use_public_png_routes(self):
        origin = urlsplit(os.environ["ADSB_PROXY_TEST_URL"])
        connection_type = {"http": http.client.HTTPConnection, "https": http.client.HTTPSConnection}[origin.scheme]
        # require every category icon and the generic test icon
        for name in ("military", "medical", "news", "generic"):
            with self.subTest(name=name):
                connection = connection_type(origin.hostname, origin.port, timeout=10)
                try:
                    connection.request("GET", f"/notification-icons/{name}.png")
                    response = connection.getresponse()
                    self.assertEqual(200, response.status)
                    self.assertEqual("image/png", response.getheader("Content-Type"))
                    self.assertEqual("cross-origin", response.getheader("Cross-Origin-Resource-Policy"))
                    png_header = response.read(26)
                    self.assertEqual(b"\x89PNG\r\n\x1a\n", png_header[:8])
                    self.assertEqual((96, 96, 8, 6), struct.unpack(">IIBB", png_header[16:26]))
                finally:
                    connection.close()

    # publish sanctuary details above the aircraft list without an extra asset request
    def test_map_sidebar_includes_site_information(self):
        html = self.map_resource("/map/")
        self.assertEqual(1, html.count('id="site-info"'))
        self.assertIn('<h1 id="site-info-title">Ballydídean Farm Sanctuary ADS-B</h1>', html)
        self.assertIn("Airspy Mini (1090Mhz) and ADSBx Orange (978Mhz)", html)
        self.assertIn("operating in the Maxwelton Valley on South Whidbey.", html)
        self.assertIn('href="https://ballydidean.farm" target="_blank" rel="noopener noreferrer"', html)
        self.assertLess(html.index('id="site-info-styles"'), html.index("</head>"))
        self.assertLess(html.index('id="sidebar_canvas"'), html.index('id="site-info"'))
        self.assertLess(html.index('id="site-info"'), html.index('id="sidebar-table"'))

    # keep tunnel redirects on the caller's public origin
    def test_map_redirects_do_not_expose_the_internal_origin(self):
        origin = urlsplit(os.environ["ADSB_PROXY_TEST_URL"])
        self.assertIn(origin.scheme, ("http", "https"))
        self.assertIsNotNone(origin.hostname)
        connection_type = {"http": http.client.HTTPConnection, "https": http.client.HTTPSConnection}[origin.scheme]
        # cover both nginx-generated map redirects
        for path in ("/", "/map"):
            with self.subTest(path=path):
                connection = connection_type(origin.hostname, origin.port, timeout=10)
                try:
                    connection.request("GET", path)
                    response = connection.getresponse()
                    self.assertEqual(response.status, 302)
                    self.assertEqual(response.getheader("Location"), "/map/")
                finally:
                    connection.close()
