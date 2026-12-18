"""Provider transport boundary tests without external traffic."""

from __future__ import annotations

import smtplib
import socket
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from adsb_admin.alert_delivery import resolve_public_addresses, send_email, send_join
from adsb_admin.alert_store import AlertStore


# provide one isolated smtp configuration with an explicit tls mode
def smtp_config(*, port: int = 465) -> dict:
    return {
        "host": "smtp.example.com",
        "port": port,
        "username": "operator",
        "password": "secret",
        "from_address": "alerts@example.com",
        "to_address": "operator@example.net",
    }


# emulate one accepted smtp session
class FakeSMTP:
    # retain submitted messages
    def __init__(self) -> None:
        self.message = None
        self.credentials = None
        self.closed = False

    # accept fixed credentials
    def login(self, username: str, password: str) -> None:
        self.credentials = (username, password)

    # accept one message
    def send_message(self, message):
        self.message = message
        return {}

    # close the session normally
    def quit(self) -> None:
        self.closed = True

    # support failed-quit cleanup
    def close(self) -> None:
        self.closed = True


# lock join routing without contacting notification providers
class JoinDeliveryTest(unittest.TestCase):
    # use one explicitly selected device with normal priority and verified tls
    def test_join_settings_and_map_link(self):
        with mock.patch("adsb_admin.apprise_channels.join_request", return_value=(200, b'{"success":true}')) as post:
            result = send_join(
                {"api_key": "a" * 32, "device_id": "b" * 32},
                title="Aircraft",
                message="Role alert",
                url="https://adsb.ballydidean.farm/map/?icao=a2cca7",
            )
        self.assertEqual("accepted", result.state)
        self.assertIn("deviceId=" + "b" * 32, post.call_args.args[0])
        self.assertIn("priority=0", post.call_args.args[0])
        from urllib.parse import parse_qs

        self.assertEqual(["https://adsb.ballydidean.farm/map/?icao=a2cca7"], parse_qs(post.call_args.args[0])["url"])
        self.assertEqual(10.0, post.call_args.args[1])

    # keep the status symbol and attributed thumbnail in their separate join fields
    def test_aircraft_photo_is_large_icon_with_credit(self):
        from urllib.parse import parse_qs

        photo = {
            "icon_url": "https://cdn.planespotters.net/12345/fixture_thumbnail.jpg",
            "photographer": "Example Photographer",
            "source_url": "https://www.planespotters.net/photo/12345/example",
        }
        with (
            mock.patch("adsb_admin.alert_delivery.aircraft_photo", return_value=photo) as lookup,
            mock.patch("adsb_admin.apprise_channels.join_request", return_value=(200, b'{"success":true}')) as request,
        ):
            result = send_join(
                {"api_key": "a" * 32, "device_id": "b" * 32},
                title="Aircraft",
                message="Flight details",
                url="https://adsb.ballydidean.farm/map/?icao=a2cca7",
                hex_id="A2CCA7",
                notification_type="medical",
            )
        self.assertEqual("accepted", result.state)
        lookup.assert_called_once_with("A2CCA7")
        fields = parse_qs(request.call_args.args[0])
        self.assertEqual([photo["icon_url"]], fields["icon"])
        self.assertEqual(["https://adsb.ballydidean.farm/notification-icons/medical.png"], fields["smallicon"])
        self.assertIn("© Example Photographer", fields["text"][0])
        self.assertIn(photo["source_url"], fields["text"][0])
        self.assertEqual([photo["source_url"]], fields["url"])
        self.assertIn("Open aircraft map", fields["text"][0])
        self.assertNotIn("image", fields)

    # missing invalid or unavailable photo metadata must not prevent ordinary push delivery
    def test_photo_failure_keeps_type_icon_and_notification(self):
        from urllib.parse import parse_qs

        # cover the documented fallback and an unexpected optional lookup failure
        for outcome in (None, {"icon_url": "https://private.invalid/image.jpg"}, TimeoutError()):
            lookup = (
                mock.Mock(side_effect=outcome) if isinstance(outcome, Exception) else mock.Mock(return_value=outcome)
            )
            with (
                self.subTest(outcome=type(outcome).__name__),
                mock.patch("adsb_admin.alert_delivery.aircraft_photo", lookup),
                mock.patch(
                    "adsb_admin.apprise_channels.join_request", return_value=(200, b'{"success":true}')
                ) as request,
            ):
                result = send_join(
                    {"api_key": "a" * 32, "device_id": "b" * 32},
                    title="Aircraft",
                    message="Flight details",
                    url="https://adsb.ballydidean.farm/map/?icao=a2cca7",
                    hex_id="A2CCA7",
                    notification_type="military",
                )
            self.assertEqual("accepted", result.state)
            fields = parse_qs(request.call_args.args[0])
            self.assertNotIn("icon", fields)
            self.assertNotIn("image", fields)
            self.assertEqual(["https://adsb.ballydidean.farm/notification-icons/military.png"], fields["smallicon"])

    # generic operator tests never perform aircraft photo lookups
    def test_generic_test_has_small_icon_without_photo_lookup(self):
        from urllib.parse import parse_qs

        with (
            mock.patch("adsb_admin.alert_delivery.aircraft_photo") as lookup,
            mock.patch("adsb_admin.apprise_channels.join_request", return_value=(200, b'{"success":true}')) as request,
        ):
            result = send_join(
                {"api_key": "a" * 32, "device_id": "b" * 32}, title="ADS-B notification test", message="Test"
            )
        self.assertEqual("accepted", result.state)
        lookup.assert_not_called()
        fields = parse_qs(request.call_args.args[0])
        self.assertEqual(["https://adsb.ballydidean.farm/notification-icons/generic.png"], fields["smallicon"])
        self.assertNotIn("icon", fields)

    # a successful http exchange is not proof of join acceptance
    def test_http_200_rejection_is_failed_and_malformed_response_unknown(self):
        # retain ambiguous outcomes without automatic duplicate delivery
        for response in (b'{"success":false}', b"{}", b"not-json"):
            with (
                self.subTest(response=response),
                mock.patch("adsb_admin.apprise_channels.join_request", return_value=(200, response)) as request,
            ):
                result = send_join({"api_key": "a" * 32, "device_id": "b" * 32}, title="Test", message="Body")
                self.assertEqual("failed" if response == b'{"success":false}' else "unknown", result.state)
                request.assert_called_once()

    # keep the transport fixed-origin bounded and unable to follow redirects
    def test_join_request_is_bounded_and_closes(self):
        from adsb_admin.apprise_channels import join_request

        response = mock.Mock(status=302)
        response.read.return_value = b"x" * 65_537
        connection = mock.Mock()
        connection.getresponse.return_value = response
        with mock.patch("http.client.HTTPSConnection", return_value=connection) as factory:
            status, content = join_request("apikey=fixture", 10)
        self.assertEqual((302, b""), (status, content))
        self.assertEqual("joinjoaomgcd.appspot.com", factory.call_args.args[0])
        self.assertEqual(443, factory.call_args.args[1])
        self.assertEqual(10, factory.call_args.kwargs["timeout"])
        self.assertTrue(factory.call_args.kwargs["context"].check_hostname)
        response.read.assert_called_once_with(65_537)
        connection.request.assert_called_once()
        connection.close.assert_called_once()

    # keep provider credentials out of debug logs even during successful delivery
    def test_join_credentials_are_not_logged(self):
        with (
            self.assertLogs("apprise", level="DEBUG") as logs,
            mock.patch("adsb_admin.apprise_channels.join_request", return_value=(200, b'{"success":true}')),
        ):
            send_join({"api_key": "a" * 32, "device_id": "b" * 32}, title="Test", message="Body")
        self.assertNotIn("a" * 32, "\n".join(logs.output))
        self.assertNotIn("b" * 32, "\n".join(logs.output))

    # reject incomplete configuration without constructing a provider request
    def test_invalid_configuration_never_sends(self):
        with mock.patch("adsb_admin.apprise_channels.join_request") as post:
            result = send_join({"api_key": "old-pushover-token", "device_id": "all"}, title="Test", message="Body")
        self.assertEqual("failed", result.state)
        post.assert_not_called()

    # do not automatically resend possibly accepted requests
    def test_failure_is_unknown(self):
        with mock.patch("adsb_admin.apprise_channels.join_request", return_value=(503, b"{}")):
            result = send_join({"api_key": "a" * 32, "device_id": "b" * 32}, title="Test", message="Body")
        self.assertEqual("unknown", result.state)


# lock public-only tls smtp behavior
class EmailDeliveryTest(unittest.TestCase):
    # reject malformed headers before resolution or smtp activity
    def test_invalid_message_headers_fail_before_resolution_or_smtp(self):
        resolver, factory = mock.Mock(), mock.Mock()
        identity = "<example@adsb.ballydidean.farm>"
        # retain every public subject boundary before message formatting
        invalid = [(subject, identity) for subject in ("", "x" * 201, "bad\rheader", "bad\nheader")]
        # retain each stable message identity boundary as well as the subject checks
        invalid += [("Alert", value) for value in ("bad", "<bad", "bad>", "<bad\rid>", "<bad\nid>")]
        # preserve the public validation contract without contacting any provider
        for subject, message_id in invalid:
            with self.subTest(subject=subject, message_id=message_id):
                result = send_email(
                    smtp_config(),
                    subject=subject,
                    body="Body",
                    message_id=message_id,
                    resolver=resolver,
                    smtp_factory=factory,
                )
                self.assertEqual(("failed", "invalid_message"), (result.state, result.error_code))
        resolver.assert_not_called()
        factory.assert_not_called()

    # retain a real durable retry lease after temporary pre-send dns failure
    def test_temporary_dns_failure_remains_retryable_in_the_store(self) -> None:
        # emulate an unavailable resolver without contacting any provider
        def unavailable(_host, _port, **_kwargs):
            raise socket.gaierror(socket.EAI_AGAIN, "temporary")

        result = send_email(
            smtp_config(),
            subject="Alert",
            body="Body",
            message_id="<dns-retry@adsb.ballydidean.farm>",
            resolver=unavailable,
        )
        self.assertEqual("retry", result.state)
        self.assertEqual("smtp_unavailable", result.error_code)
        with tempfile.TemporaryDirectory() as directory:
            store = AlertStore(Path(directory) / "alerts.sqlite3")
            try:
                event_id = store.observe_aircraft(
                    hex_id="A2CCA7",
                    label="News helicopter",
                    categories=("news",),
                    bands={"1090"},
                    required_bands={"1090"},
                    observed_at=100,
                    config_revision=1,
                    enabled=True,
                )
                first = store.claim_deliveries(now=101, config_revision=1, enabled=True, channel="email")[0]
                store.complete_delivery(event_id, "email", result, now=102)
                self.assertEqual([], store.claim_deliveries(now=106, config_revision=1, enabled=True, channel="email"))
                second = store.claim_deliveries(now=107, config_revision=1, enabled=True, channel="email")[0]
                self.assertEqual(first["message_id"], second["message_id"])
                self.assertEqual(2, second["attempt"])
            finally:
                store.close()

    # keep private destinations permanently rejected rather than retrying them
    def test_private_dns_destination_is_still_rejected(self) -> None:
        # return only a loopback destination from the isolated resolver
        def private(_host, _port, **_kwargs):
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 465))]

        result = send_email(
            smtp_config(),
            subject="Alert",
            body="Body",
            message_id="<private@adsb.ballydidean.farm>",
            resolver=private,
        )
        self.assertEqual("failed", result.state)
        self.assertEqual("smtp_destination_rejected", result.error_code)

    # return one deterministic public dns answer
    @staticmethod
    def public_resolver(_host, _port, **_kwargs):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0))]

    # reject private, loopback, and mixed dns answers
    def test_resolution_rejects_any_nonpublic_answer(self) -> None:
        # return a rebinding-style mixed answer
        def mixed(_host, _port, **_kwargs):
            return [
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0)),
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 0)),
            ]

        with self.assertRaises(ValueError):
            resolve_public_addresses("smtp.example.com", 465, resolver=mixed)

        # reject resolver amplification before connection attempts
        def too_many(_host, _port, **_kwargs):
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (f"93.184.216.{index}", 0)) for index in range(30, 35)]

        with self.assertRaises(ValueError):
            resolve_public_addresses("smtp.example.com", 465, resolver=too_many)

    # accept one message with its stable id and configured destination
    def test_successful_server_acceptance(self) -> None:
        client = FakeSMTP()

        # return the isolated fake session
        def factory(_config, addresses, _context, timeout):
            self.assertEqual(((socket.AF_INET, "93.184.216.34"),), addresses)
            self.assertGreater(timeout, 0)
            return client

        config = smtp_config()
        result = send_email(
            config,
            subject="Local aircraft",
            body="Role alert",
            message_id="<event.email@adsb.ballydidean.farm>",
            resolver=self.public_resolver,
            smtp_factory=factory,
        )
        self.assertEqual("accepted", result.state)
        self.assertEqual("<event.email@adsb.ballydidean.farm>", client.message["Message-ID"])
        self.assertEqual(("operator", "secret"), client.credentials)
        self.assertTrue(client.closed)

    # retain all previously supported smtp addresses and exactly one stable message id
    def test_apprise_preserves_rfc_mailboxes_and_plain_text(self):
        client = FakeSMTP()
        config = {**smtp_config(), "from_address": "ops'tag@example.com", "to_address": "recipient'tag@example.net"}
        result = send_email(
            config,
            subject="Test",
            body="literal \nmessage",
            message_id="<stable@example.com>",
            resolver=self.public_resolver,
            smtp_factory=lambda *_args: client,
        )
        self.assertEqual("accepted", result.state)
        self.assertEqual(config["from_address"], client.message["From"])
        self.assertEqual(config["to_address"], client.message["To"])
        self.assertEqual(["<stable@example.com>"], client.message.get_all("Message-ID"))
        self.assertEqual("literal \nmessage", client.message.get_content().rstrip("\n"))

    # mark ambiguous disconnects unknown and authentication failures permanent
    def test_unknown_disconnect_and_permanent_authentication_failure(self) -> None:
        config = smtp_config(port=587)

        # disconnect after a connection may have accepted data
        class DisconnectSMTP(FakeSMTP):
            # emulate an ambiguous send disconnect
            def send_message(self, _message):
                raise smtplib.SMTPServerDisconnected()

        # reject credentials before a message is accepted
        class AuthSMTP(FakeSMTP):
            # emulate documented auth failure
            def login(self, _username: str, _password: str) -> None:
                raise smtplib.SMTPAuthenticationError(535, b"rejected")

        unknown = send_email(
            config,
            subject="Alert",
            body="Body",
            message_id="<one@adsb.ballydidean.farm>",
            resolver=self.public_resolver,
            smtp_factory=lambda *_args: DisconnectSMTP(),
        )
        failed = send_email(
            config,
            subject="Alert",
            body="Body",
            message_id="<two@adsb.ballydidean.farm>",
            resolver=self.public_resolver,
            smtp_factory=lambda *_args: AuthSMTP(),
        )
        self.assertEqual("unknown", unknown.state)
        self.assertEqual("failed", failed.state)

    # retry a clearly pre-acceptance temporary smtp response
    def test_temporary_smtp_rejection_is_retryable(self) -> None:
        config = smtp_config()

        # reject data before acceptance with a transient response
        class TemporarySMTP(FakeSMTP):
            # emulate one transient server response
            def send_message(self, _message):
                raise smtplib.SMTPDataError(451, b"try later")

        result = send_email(
            config,
            subject="Alert",
            body="Body",
            message_id="<temporary@adsb.ballydidean.farm>",
            resolver=self.public_resolver,
            smtp_factory=lambda *_args: TemporarySMTP(),
        )
        self.assertEqual("retry", result.state)
        self.assertGreaterEqual(result.retry_after, 5)

    # distinguish socket failures before and during the mail transaction
    def test_oserror_after_data_is_unknown_but_login_failure_retries(self) -> None:
        config = smtp_config()

        # fail before the mail transaction starts
        class LoginSocketFailure(FakeSMTP):
            # emulate a pre-data socket failure
            def login(self, _username: str, _password: str) -> None:
                raise OSError("disconnected")

        # fail after DATA may have reached the server
        class DataSocketFailure(FakeSMTP):
            # emulate an ambiguous data socket failure
            def send_message(self, _message):
                raise OSError("disconnected")

        retry = send_email(
            config,
            subject="Alert",
            body="Body",
            message_id="<login-failure@adsb.ballydidean.farm>",
            resolver=self.public_resolver,
            smtp_factory=lambda *_args: LoginSocketFailure(),
        )
        unknown = send_email(
            config,
            subject="Alert",
            body="Body",
            message_id="<data-failure@adsb.ballydidean.farm>",
            resolver=self.public_resolver,
            smtp_factory=lambda *_args: DataSocketFailure(),
        )
        self.assertEqual("retry", retry.state)
        self.assertEqual("unknown", unknown.state)


# run focused checks directly
if __name__ == "__main__":
    unittest.main()
