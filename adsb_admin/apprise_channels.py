"""Apprise channel formatting backed by the station-owned transports."""

from email import message_from_string
from email.policy import default

from apprise import NotifyFormat
from apprise.plugins.email import NotifyEmail
from apprise.plugins.join import NotifyJoin


# retain apprise email formatting without weakening the station transport boundary
class StationEmail(NotifyEmail):
    # bind one exact envelope and a transport callback without exposing credentials
    def __init__(self, config, message_id, submit, asset):
        super().__init__(
            asset=asset,
            host=config["host"],
            smtp_host=config["host"],
            port=config["port"],
            secure=True,
            secure_mode="ssl" if config["port"] == 465 else "starttls",
            from_addr="sender@example.invalid",
            targets=["recipient@example.invalid"],
            notify_format=NotifyFormat.TEXT,
        )
        # retain station-validated mailboxes that apprise's narrower parser cannot represent
        self.from_addr = (False, config["from_address"])
        self.targets = [(False, config["to_address"])]
        self._message_id = message_id
        self._submit = submit

    # format exactly one plain-text message and hand it to the pinned socket transport
    def send(self, body, title="", **kwargs):
        prepared = next(
            self.prepare_emails(
                subject=title,
                body=body,
                from_addr=self.from_addr,
                to=self.targets,
                smtp_host=self.smtp_host,
                notify_format=NotifyFormat.TEXT,
            )
        )
        message = message_from_string(prepared.body, policy=default)
        message.replace_header("Message-ID", self._message_id)
        return self._submit(message)


# bound the fixed join response and never follow credential-bearing redirects
def join_request(query, timeout):
    import http.client
    import ssl

    connection = http.client.HTTPSConnection(
        "joinjoaomgcd.appspot.com", 443, timeout=timeout, context=ssl.create_default_context()
    )
    try:
        connection.request(
            "POST", "/_ah/api/messaging/v1/sendPush?" + query, body=b"", headers={"User-Agent": "adsb-alerts/1"}
        )
        response = connection.getresponse()
        content = response.read(65_537)
        # oversized responses cannot establish provider acceptance
        if len(content) > 65_536:
            return response.status, b""
        return response.status, content
    finally:
        connection.close()


# preserve apprise join formatting while enforcing the provider success contract
class StationJoin(NotifyJoin):
    # retain one validated aircraft click action without changing generic test notifications
    def __init__(self, *, click_url=None, small_icon=None, large_icon=None, **kwargs):
        super().__init__(**kwargs)
        self.click_url = click_url
        self.small_icon = small_icon
        self.large_icon = large_icon
        self.provider_rejected = False

    # submit one explicit device without upstream raw-url logging or hidden retries
    def send(self, body, title="", **kwargs):
        import json
        from urllib.parse import urlencode

        query = urlencode(
            {
                "apikey": self.apikey,
                "deviceId": self.targets[0],
                "title": title,
                "text": body,
                "priority": str(self.priority),
            }
        )
        # attach only the station-validated aircraft map action
        if self.click_url:
            query += "&" + urlencode({"url": self.click_url})
        # keep the monochrome status icon separate from the optional aircraft thumbnail
        if self.small_icon:
            query += "&" + urlencode({"smallicon": self.small_icon})
        # use the thumbnail as the large icon rather than an expanded image attachment
        if self.large_icon:
            query += "&" + urlencode({"icon": self.large_icon})
        try:
            status, content = join_request(query, sum(self.request_timeout))
            payload = json.loads(content)
        except Exception:
            # never resend a request with an ambiguous outcome
            return False
        # a documented negative acknowledgement is a known rejection rather than ambiguous delivery
        self.provider_rejected = status == 200 and isinstance(payload, dict) and payload.get("success") is False
        return status == 200 and isinstance(payload, dict) and payload.get("success") is True
