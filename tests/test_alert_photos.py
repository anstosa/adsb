"""Bounded aircraft photo enrichment without contacting a provider."""

import http.client
import json
import threading
import time
import unittest
from unittest.mock import Mock, patch

from adsb_admin.alert_delivery import aircraft_photo

THUMBNAIL = "https://cdn.planespotters.net/fixture/aircraft_t.jpg"
PHOTO_PAGE = "https://www.planespotters.net/photo/12345/aircraft"
PHOTO = {
    "thumbnail": {"src": THUMBNAIL},
    "thumbnail_large": {"src": "https://cdn.planespotters.net/fixture/aircraft_l.jpg"},
    "link": PHOTO_PAGE,
    "photographer": "Fixture Photographer",
}


# exercise optional thumbnail selection using only in-memory fixtures
class AircraftPhotoTest(unittest.TestCase):
    # use the regular thumbnail and its attribution after skipping incomplete records
    def test_selects_first_attributed_regular_thumbnail(self):
        request = Mock(return_value=(200, json.dumps({"photos": [None, {"thumbnail": {}}, PHOTO]}).encode()))
        self.assertEqual(
            {"icon_url": THUMBNAIL, "photographer": "Fixture Photographer", "source_url": PHOTO_PAGE},
            aircraft_photo("Aa123B", requester=request),
        )
        request.assert_called_once_with("aa123b", 2.0)

    # accept the current regular-thumbnail origin without permitting suffix or credential tricks
    def test_current_thumbnail_origin(self):
        row = {**PHOTO, "thumbnail": {"src": "https://t.plnspttrs.net/43495/1864265_b4e8176cfe_280.jpg"}}
        photo = aircraft_photo("aa123b", requester=Mock(return_value=(200, json.dumps({"photos": [row]}).encode())))
        self.assertEqual(row["thumbnail"]["src"], photo["icon_url"])

    # a stalled enrichment request cannot hold both notification sender lanes
    def test_deadline_and_single_worker_saturation(self):
        from adsb_admin.alert_delivery import _PHOTO_LOOKUP_SLOT

        started = threading.Event()
        release = threading.Event()

        # emulate a stuck resolver or slow-drip response without any network access
        def stalled_request(_identity, _timeout):
            started.set()
            release.wait()
            return 200, json.dumps({"photos": [PHOTO]}).encode()

        before = time.monotonic()
        try:
            self.assertIsNone(aircraft_photo("aa123b", requester=stalled_request, timeout=0.03))
            self.assertTrue(started.is_set())
            self.assertLess(time.monotonic() - before, 0.8)
            second = Mock()
            self.assertIsNone(aircraft_photo("aa123b", requester=second))
            second.assert_not_called()
        finally:
            release.set()
            self.assertTrue(_PHOTO_LOOKUP_SLOT.acquire(timeout=2))
            _PHOTO_LOOKUP_SLOT.release()
        self.assertIsNotNone(
            aircraft_photo("aa123b", requester=Mock(return_value=(200, json.dumps({"photos": [PHOTO]}).encode())))
        )

    # never look up anonymous or otherwise untrusted aircraft identities
    def test_rejects_invalid_identity_without_request(self):
        request = Mock()
        # reject nontext, malformed and query-bearing inputs
        for identity in (None, "", "~aa123b", " aa123b", "aa123b\n", "aa123b?reg=unknown", "ＡA123B"):
            with self.subTest(identity=identity):
                self.assertIsNone(aircraft_photo(identity, requester=request))
        request.assert_not_called()

    # omit all optional photo metadata when the response is unavailable or invalid
    def test_unavailable_malformed_and_oversized_responses(self):
        nested = b'{"photos":[' + b"[" * 2_000 + b"0" + b"]" * 2_000 + b"]}"
        # avoid interpreting an error reply as a successful photo document
        for response in (
            (404, json.dumps({"photos": [PHOTO]}).encode()),
            (302, json.dumps({"photos": [PHOTO]}).encode()),
            (200, b'{"photos":[]}'),
            (200, b'{"photos":null}'),
            (200, b"[]"),
            (200, b"\xff"),
            (200, nested),
            (200, b"{}".ljust(65_537)),
        ):
            with self.subTest(status=response[0], size=len(response[1])):
                self.assertIsNone(aircraft_photo("aa123b", requester=Mock(return_value=response)))
        # treat timeout and broken HTTP framing as missing photos without retrying
        for error in (TimeoutError(), http.client.HTTPException()):
            request = Mock(side_effect=error)
            self.assertIsNone(aircraft_photo("aa123b", requester=request))
            request.assert_called_once()

    # use only explicit provider urls with complete and printable attribution
    def test_rejects_untrusted_urls_and_incomplete_attribution(self):
        # cover data urls, alternate origins, userinfo and parsed path ambiguity
        for image in (
            "http://cdn.planespotters.net/fixture/aircraft_t.jpg",
            "https://t.plnspttrs.net.other.invalid/43495/1864265_b4e8176cfe_280.jpg",
            "https://t.plnspttrs.net@127.0.0.1/43495/photo.jpg",
            "https://cdn.planespotters.net.other.invalid/fixture/aircraft_t.jpg",
            "https://cdn.planespotters.net@127.0.0.1/fixture/aircraft_t.jpg",
            "https://cdn.planespotters.net:444/fixture/aircraft_t.jpg",
            "https://cdn.planespotters.net/fixture/../aircraft_t.jpg",
            "https://cdn.planespotters.net/%2F%2Fexample.invalid/aircraft_t.jpg",
            f"{THUMBNAIL}?redirect=unknown",
            f"{THUMBNAIL}#fragment",
            f"{THUMBNAIL}\n",
            "data:image/png;base64,AAAA",
        ):
            with self.subTest(image=image):
                row = {**PHOTO, "thumbnail": {"src": image}}
                self.assertIsNone(
                    aircraft_photo("aa123b", requester=Mock(return_value=(200, json.dumps({"photos": [row]}).encode())))
                )
        # do not use the large image alone or guess a missing credit or source page
        for updates in (
            {"thumbnail": None},
            {"link": "https://example.invalid/photo/12345/aircraft"},
            {"link": "https://planespotters.net/redirect/aircraft"},
            {"link": "https://planespotters.net/photo/12345/.."},
            {"link": ""},
            {"photographer": ""},
            {"photographer": "Name\nMore text"},
            {"photographer": "Name".ljust(121)},
        ):
            with self.subTest(updates=updates):
                row = {**PHOTO, **updates}
                self.assertIsNone(
                    aircraft_photo("aa123b", requester=Mock(return_value=(200, json.dumps({"photos": [row]}).encode())))
                )

    # constrain the network to one verified request and one bounded metadata read
    def test_uses_fixed_verified_https_origin_and_bounded_metadata(self):
        response = Mock(status=200)
        response.read.return_value = b"{}".ljust(65_537)
        connection = Mock()
        connection.getresponse.return_value = response
        with patch("http.client.HTTPSConnection", return_value=connection) as factory:
            self.assertIsNone(aircraft_photo("aa123b"))
        self.assertEqual(("api.planespotters.net", 443), factory.call_args.args)
        self.assertEqual(2.0, factory.call_args.kwargs["timeout"])
        self.assertTrue(factory.call_args.kwargs["context"].check_hostname)
        self.assertEqual(("GET", "/pub/photos/hex/aa123b"), connection.request.call_args.args)
        self.assertIn("https://adsb.ballydidean.farm/", connection.request.call_args.kwargs["headers"]["User-Agent"])
        connection.request.assert_called_once()
        response.read.assert_called_once_with(65_537)
        connection.close.assert_called_once()

    # do not read or follow a redirect response
    def test_redirect_is_not_followed(self):
        connection = Mock()
        response = Mock(status=302)
        connection.getresponse.return_value = response
        with patch("http.client.HTTPSConnection", return_value=connection) as factory:
            self.assertIsNone(aircraft_photo("aa123b"))
        factory.assert_called_once()
        connection.request.assert_called_once()
        response.read.assert_not_called()
        connection.close.assert_called_once()
