"""Apprise channels with bounded station-owned SMTP transport."""

from __future__ import annotations

import ipaddress
import queue
import smtplib
import socket
import ssl
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from email.message import EmailMessage
from typing import Any

DELIVERY_TIMEOUT_SECONDS = 10.0


@dataclass(frozen=True)
class DeliveryResult:
    """Record only safe transport outcome metadata."""

    state: str
    error_code: str | None = None
    retry_after: float | None = None


# send through the fixed join plugin without exposing provider urls to logs
def send_join(
    config: dict[str, Any],
    *,
    title: str,
    message: str,
    url: str | None = None,
    notification_type: str = "generic",
    hex_id: str | None = None,
    timeout: float = DELIVERY_TIMEOUT_SECONDS,
) -> DeliveryResult:
    import re

    # reject malformed credentials before apprise can log them
    if not re.fullmatch(r"[A-Za-z0-9]{32}", config.get("api_key", "")) or not re.fullmatch(
        r"[A-Fa-f0-9]{32}", config.get("device_id", "")
    ):
        return DeliveryResult("failed", "join_not_configured")
    # keep one bounded provider message and a complete aircraft link
    if not title or len(title) > 250 or not message or len(message) > 1_024:
        return DeliveryResult("failed", "invalid_message")
    suffix = ""
    # accept only application-owned aircraft map links
    if url:
        if not re.fullmatch(r"https://adsb\.ballydidean\.farm/map/\?icao=[a-f0-9]{6}", url):
            return DeliveryResult("failed", "invalid_url")
        suffix = "\nOpen aircraft map: " + url
    # keep icon selection independent of category routing or message contents
    icon_type = notification_type if notification_type in ("medical", "military", "news") else "generic"
    small_icon = f"https://adsb.ballydidean.farm/notification-icons/{icon_type}.png"
    photo = None
    # enrich only genuine aircraft that already have the matching validated map link
    if (
        isinstance(hex_id, str)
        and re.fullmatch(r"[A-Fa-f0-9]{6}", hex_id)
        and url == (f"https://adsb.ballydidean.farm/map/?icao={hex_id.lower()}")
    ):
        try:
            photo = aircraft_photo(hex_id)
            # discard malformed optional enrichment without degrading the notification
            if not valid_photo(photo):
                photo = None
        except Exception:
            # a photo service failure cannot prevent aircraft delivery
            photo = None
    # retain photographer credit and a visible path to the original photo
    if photo:
        suffix += f"\nPhoto © {photo['photographer']}: {photo['source_url']}"
    try:
        from apprise import Apprise, AppriseAsset, NotifyFormat

        from adsb_admin.apprise_channels import StationJoin

        asset = AppriseAsset(async_mode=False, storage_mode="memory", secure_logging=True)
        plugin = StationJoin(
            click_url=photo["source_url"] if photo else url,
            small_icon=small_icon,
            large_icon=photo["icon_url"] if photo else None,
            apikey=config["api_key"],
            targets=[config["device_id"]],
            include_image=False,
            priority=0,
            cto=timeout / 2,
            rto=timeout / 2,
            verify=True,
            redirect=False,
            retry=0,
            asset=asset,
        )
        app = Apprise(asset=asset)
        app.add(plugin)
        accepted = app.notify(title=title, body=message[: 1_000 - len(suffix)] + suffix, body_format=NotifyFormat.TEXT)
    except Exception:
        # do not expose credential-bearing plugin exceptions or resend ambiguous requests
        return DeliveryResult("unknown", "transport_outcome_unknown")
    # report explicit provider rejection without retrying the notification
    if plugin.provider_rejected:
        return DeliveryResult("failed", "provider_rejected")
    return DeliveryResult("accepted") if accepted else DeliveryResult("unknown", "transport_outcome_unknown")


# resolve one hostname and reject every non-public answer
def resolve_public_addresses(
    hostname: str,
    port: int,
    *,
    resolver: Callable[..., list[tuple[Any, ...]]] = socket.getaddrinfo,
) -> tuple[tuple[int, str], ...]:
    try:
        results = resolver(hostname, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise OSError("smtp_dns_failed") from exc
    addresses: list[tuple[int, str]] = []
    # validate each dns answer before connecting
    for family, _socket_type, _protocol, _canonical_name, socket_address in results:
        address = socket_address[0]
        try:
            parsed = ipaddress.ip_address(address)
        except ValueError as exc:
            raise ValueError("smtp_dns_invalid") from exc
        # fail closed on private or special-use answers
        if not parsed.is_global:
            raise ValueError("smtp_address_not_public")
        item = (family, address)
        # preserve unique resolver order
        if item not in addresses:
            addresses.append(item)
        # bound connection attempts even under hostile resolver output
        if len(addresses) > 4:
            raise ValueError("smtp_dns_too_many_addresses")
    # require at least one connectable answer
    if not addresses:
        raise ValueError("smtp_dns_empty")
    return tuple(addresses)


# create a connected smtp client against one approved address
def _open_smtp(
    config: dict[str, Any],
    addresses: tuple[tuple[int, str], ...],
    context: ssl.SSLContext,
    timeout: float,
) -> smtplib.SMTP:
    hostname = config["host"]
    port = config["port"]
    last_error: OSError | None = None
    raw_socket: socket.socket | None = None
    deadline = time.monotonic() + timeout
    # attempt only the resolver-approved addresses
    for family, address in addresses:
        candidate: socket.socket | None = None
        try:
            remaining = deadline - time.monotonic()
            # keep the complete address-list connection phase bounded
            if remaining <= 0:
                break
            candidate = socket.socket(family, socket.SOCK_STREAM)
            candidate.settimeout(remaining)
            candidate.connect((address, port))
            candidate.settimeout(timeout)
            raw_socket = candidate
            break
        except OSError as exc:
            last_error = exc
            # close only a successfully allocated socket
            if candidate is not None:
                candidate.close()
    # surface a pre-session connection failure
    if raw_socket is None:
        raise OSError("smtp connect failed") from last_error
    # negotiate implicit tls with original-name sni
    if port == 465:
        client: smtplib.SMTP = smtplib.SMTP_SSL(timeout=timeout, context=context)
        client._host = hostname
        client.sock = context.wrap_socket(raw_socket, server_hostname=hostname)
        code, _message = client.getreply()
        # require a valid smtp greeting
        if code != 220:
            client.close()
            raise smtplib.SMTPConnectError(code, b"invalid greeting")
        client.ehlo_or_helo_if_needed()
        return client
    client = smtplib.SMTP(timeout=timeout)
    client._host = hostname
    client.sock = raw_socket
    code, _message = client.getreply()
    # require a valid smtp greeting
    if code != 220:
        client.close()
        raise smtplib.SMTPConnectError(code, b"invalid greeting")
    client.ehlo()
    # refuse plaintext fallback
    if not client.has_extn("starttls"):
        client.close()
        raise ssl.SSLError("smtp STARTTLS is required")
    client.starttls(context=context)
    client.ehlo()
    return client


# send one tls-protected email
def _submit_email(
    config: dict[str, Any],
    *,
    prepared_message: EmailMessage,
    resolver: Callable[..., list[tuple[Any, ...]]] = socket.getaddrinfo,
    smtp_factory: Callable[[dict[str, Any], tuple[tuple[int, str], ...], ssl.SSLContext, float], Any] | None = None,
    timeout: float = DELIVERY_TIMEOUT_SECONDS,
) -> DeliveryResult:
    try:
        addresses = resolve_public_addresses(config["host"], config["port"], resolver=resolver)
    except OSError:
        return DeliveryResult("retry", "smtp_unavailable", 5.0)
    except (KeyError, ValueError):
        return DeliveryResult("failed", "smtp_destination_rejected")
    message = prepared_message
    context = ssl.create_default_context()
    factory = smtp_factory or _open_smtp
    client: Any = None
    may_have_sent = False
    try:
        client = factory(config, addresses, context, timeout)
        client.login(config["username"], config["password"])
        may_have_sent = True
        refused = client.send_message(message)
        # treat any refused recipient as a permanent failure
        if refused:
            return DeliveryResult("failed", "smtp_recipient_refused")
        return DeliveryResult("accepted")
    except smtplib.SMTPAuthenticationError:
        return DeliveryResult("failed", "smtp_authentication_failed")
    except (ssl.CertificateError, ssl.SSLError):
        return DeliveryResult("failed", "smtp_tls_failed")
    except smtplib.SMTPRecipientsRefused as exc:
        codes = [value[0] for value in exc.recipients.values() if isinstance(value, tuple) and value]
        # retry only an entirely transient recipient refusal
        if codes and all(400 <= code <= 499 for code in codes):
            return DeliveryResult("retry", "smtp_temporarily_rejected", 5.0)
        return DeliveryResult("failed", "smtp_recipient_refused")
    except (smtplib.SMTPSenderRefused, smtplib.SMTPDataError) as exc:
        # retry documented transient smtp response codes before acceptance
        if 400 <= exc.smtp_code <= 499:
            return DeliveryResult("retry", "smtp_temporarily_rejected", 5.0)
        return DeliveryResult("failed", "smtp_rejected")
    except (TimeoutError, socket.timeout, smtplib.SMTPServerDisconnected):
        # distinguish failures before DATA from possibly accepted messages
        if may_have_sent:
            return DeliveryResult("unknown", "transport_outcome_unknown")
        return DeliveryResult("retry", "smtp_unavailable", 5.0)
    except (smtplib.SMTPConnectError, smtplib.SMTPHeloError):
        return DeliveryResult("retry", "smtp_unavailable", 5.0)
    except OSError:
        # generic socket failures during DATA have ambiguous acceptance
        if may_have_sent:
            return DeliveryResult("unknown", "transport_outcome_unknown")
        return DeliveryResult("retry", "smtp_unavailable", 5.0)
    except smtplib.SMTPException:
        return DeliveryResult("failed", "smtp_rejected")
    finally:
        # close without masking the recorded delivery outcome
        if client is not None:
            try:
                client.quit()
            except (OSError, smtplib.SMTPException):
                client.close()


# route email through apprise while retaining pinned tls sockets and precise outcomes
def send_email(
    config: dict[str, Any],
    *,
    subject: str,
    body: str,
    message_id: str,
    resolver: Callable[..., list[tuple[Any, ...]]] = socket.getaddrinfo,
    smtp_factory: Callable[..., Any] | None = None,
    timeout: float = DELIVERY_TIMEOUT_SECONDS,
) -> DeliveryResult:
    from adsb_admin.alert_config import _mailbox

    fields: dict[str, str] = {}
    _mailbox(config.get("from_address"), "smtp.from_address", fields)
    _mailbox(config.get("to_address"), "smtp.to_address", fields)
    # reject invalid envelopes and headers before constructing an apprise message
    if fields or config.get("port") not in (465, 587):
        return DeliveryResult("failed", "smtp_destination_rejected")
    # preserve the existing strict message-header contract
    if (
        not subject
        or len(subject) > 200
        or "\r" in subject
        or "\n" in subject
        or not message_id.startswith("<")
        or not message_id.endswith(">")
        or "\r" in message_id
        or "\n" in message_id
    ):
        return DeliveryResult("failed", "invalid_message")

    from apprise import Apprise, AppriseAsset, NotifyFormat

    from adsb_admin.apprise_channels import StationEmail

    outcome = DeliveryResult("failed", "invalid_message")

    # retain the transport result independently of apprise's boolean projection
    def submit(message: EmailMessage) -> bool:
        nonlocal outcome
        outcome = _submit_email(
            config,
            prepared_message=message,
            resolver=resolver,
            smtp_factory=smtp_factory,
            timeout=timeout,
        )
        return outcome.state == "accepted"

    try:
        asset = AppriseAsset(async_mode=False, storage_mode="memory", secure_logging=True)
        app = Apprise(asset=asset)
        app.add(StationEmail(config, message_id, submit, asset))
        app.notify(title=subject, body=body, body_format=NotifyFormat.TEXT)
    except Exception:
        # preserve safe metadata without logging credentials or provider responses
        return DeliveryResult("unknown", "transport_outcome_unknown")
    return outcome


MAX_PHOTO_RESPONSE_BYTES = 64 * 1024
_PHOTO_LOOKUP_SLOT = threading.BoundedSemaphore(1)


# permit only attributed ordinary thumbnails on the established provider origins
def valid_photo(photo: Any) -> bool:
    import re

    # require a complete narrow message attachment description
    if not isinstance(photo, dict) or photo.keys() != {"icon_url", "photographer", "source_url"}:
        return False
    icon, photographer, source = (photo[key] for key in ("icon_url", "photographer", "source_url"))
    # keep optional metadata small printable and unambiguous
    if (
        not isinstance(icon, str)
        or not isinstance(source, str)
        or not isinstance(photographer, str)
        or not 0 < len(photographer) <= 120
        or not photographer.strip()
        or not photographer.isprintable()
        or max(len(icon), len(source)) > 400
    ):
        return False
    # use literal urls without credentials explicit ports queries escapes or relative segments
    return bool(
        re.fullmatch(
            r"https://(?:cdn\.planespotters\.net|t\.plnspttrs\.net)/(?:[A-Za-z0-9_-]+/)*[A-Za-z0-9_.-]+\.(?:jpe?g|png|webp)",
            icon,
        )
        and re.fullmatch(
            r"https://(?:www\.)?planespotters\.net/photo/[0-9]+(?:/[A-Za-z0-9_-][A-Za-z0-9_.-]*)?/?", source
        )
    )


# fetch only fixed-origin photo metadata without redirects or image byte transfers
def _request_aircraft_photo(hex_id: str, timeout: float) -> tuple[int, bytes]:
    import http.client

    connection = http.client.HTTPSConnection(
        "api.planespotters.net", 443, timeout=timeout, context=ssl.create_default_context()
    )
    try:
        connection.request(
            "GET",
            f"/pub/photos/hex/{hex_id}",
            headers={
                "Accept": "application/json",
                "User-Agent": "ADS-B aircraft alerts (https://adsb.ballydidean.farm/)",
            },
        )
        response = connection.getresponse()
        # omit unavailable responses without following redirects or reading their bodies
        if response.status != 200:
            return response.status, b""
        return response.status, response.read(MAX_PHOTO_RESPONSE_BYTES + 1)
    finally:
        connection.close()


# select an optional regular thumbnail for one exact aircraft identity
def _fetch_aircraft_photo(
    hex_id: str,
    *,
    requester: Callable[[str, float], tuple[int, bytes]] | None = None,
    timeout: float = 2.0,
) -> dict[str, str] | None:
    import http.client
    import json

    from adsb_admin.alert_catalog import normalize_icao

    identity = normalize_icao(hex_id)
    # reject anonymous or nonstandard identities before any external request
    if identity is None:
        return None
    try:
        status, content = (requester or _request_aircraft_photo)(identity.lower(), timeout)
        # bound the response even when the transport is replaced by a test double
        if status != 200 or not isinstance(content, bytes) or len(content) > MAX_PHOTO_RESPONSE_BYTES:
            return None
        value = json.loads(content)
    except (http.client.HTTPException, OSError, ValueError, RecursionError):
        # photo metadata failure must not prevent sending the notification
        return None
    photos = value.get("photos") if isinstance(value, dict) else None
    # require the public provider's photo list shape
    if not isinstance(photos, list):
        return None
    # choose the first complete valid thumbnail without substituting its large variant
    for row in photos:
        # skip malformed records
        if not isinstance(row, dict) or not isinstance(row.get("thumbnail"), dict):
            continue
        photo = {
            "icon_url": row["thumbnail"].get("src"),
            "photographer": row.get("photographer"),
            "source_url": row.get("link"),
        }
        # retain the credit and original page with the asset link
        if valid_photo(photo):
            return {**photo, "photographer": photo["photographer"].strip()}
    return None


# skip optional enrichment when its single isolated worker is busy or the caller deadline expires
def aircraft_photo(
    hex_id: str,
    *,
    requester: Callable[[str, float], tuple[int, bytes]] | None = None,
    timeout: float = 2.0,
) -> dict[str, str] | None:
    from adsb_admin.alert_catalog import normalize_icao

    # reject invalid identities and skip saturated lookups without holding a sender slot
    if normalize_icao(hex_id) is None or not _PHOTO_LOOKUP_SLOT.acquire(blocking=False):
        return None
    result: queue.Queue[dict[str, str] | None] = queue.Queue(maxsize=1)

    # keep stalled dns or slow responses isolated from both notification sender lanes
    def lookup() -> None:
        photo = None
        try:
            photo = _fetch_aircraft_photo(hex_id, requester=requester, timeout=timeout)
        except Exception:
            # optional enrichment cannot turn an otherwise deliverable push into a failure
            pass
        finally:
            _PHOTO_LOOKUP_SLOT.release()
        result.put_nowait(photo)

    try:
        threading.Thread(target=lookup, name="alert-photo", daemon=True).start()
    except Exception:
        # preserve capacity when the runtime cannot allocate a worker thread
        _PHOTO_LOOKUP_SLOT.release()
        return None
    try:
        return result.get(timeout=min(2.0, max(0.0, timeout)))
    except queue.Empty:
        # at most one daemon lookup remains and later notifications immediately skip it
        return None
