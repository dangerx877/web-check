"""Notifications: desktop, e-mail (SMTP), webhooks (generic JSON, Slack, Microsoft Teams).

``platform.notifications.notify(title, message, severity="high", category="vuln.kev")`` evaluates the
configured rules and dispatches to the matching channels, rate-limited, de-duplicated, stored in the
``notifications`` table (notification centre) and audit-logged.

Rules (``[notifications] rules = [...]``): ``{category = "vuln.*", min_severity = "high",
channels = ["email", "webhook:soc"]}``; channel names: ``desktop``, ``email``, ``webhook:<name>``,
``webhook:*``. Without rules: everything goes to ``desktop``; severity >= high also to ``email`` and all
webhooks (when configured).

Channel configuration: SMTP settings in ``[notifications]`` with the password in the secret store as
``notifications.smtp_password``; webhooks as ``{name, url, format = json|slack|teams, allow_private,
secret_name}`` – with ``secret_name`` the body is signed: ``X-WCP-Signature: sha256=<hmac hex>``.
The GUI registers a desktop callback via :meth:`NotificationService.on_desktop`.
"""

from __future__ import annotations

import collections
import datetime as _dt
import fnmatch
import hashlib
import hmac
import json
import logging
import smtplib
import ssl
import threading
import time
from dataclasses import dataclass, field
from email.message import EmailMessage
from typing import TYPE_CHECKING, Any, Callable

from sqlalchemy import Index, String, Text, select, update
from sqlalchemy.orm import Mapped, mapped_column

from .db import Base, BigIntPK, JSONType, UTCDateTime, utcnow

if TYPE_CHECKING:  # pragma: no cover
    from .services import Platform

log = logging.getLogger(__name__)
SEVERITIES = ("info", "low", "medium", "high", "critical")
SEV_COLORS = {"info": "808080", "low": "2f81f7", "medium": "d29922", "high": "f0883e", "critical": "da3633"}
SMTP_PASSWORD_SECRET = "notifications.smtp_password"
DEFAULT_RULES = [{"category": "*", "min_severity": "info", "channels": ["desktop"]},
                 {"category": "*", "min_severity": "high", "channels": ["email", "webhook:*"]}]


class NotificationRecord(Base):
    __tablename__ = "notifications"
    __table_args__ = (Index("ix_notifications_ts", "ts"),)
    id: Mapped[int] = mapped_column(BigIntPK, primary_key=True, autoincrement=True)
    ts: Mapped[_dt.datetime] = mapped_column(UTCDateTime(), nullable=False, default=utcnow)
    title: Mapped[str] = mapped_column(String(300), nullable=False)
    message: Mapped[str] = mapped_column(Text, nullable=False, default="")
    severity: Mapped[str] = mapped_column(String(16), nullable=False, default="info")
    category: Mapped[str] = mapped_column(String(100), nullable=False, default="general")
    url: Mapped[str] = mapped_column(Text, nullable=False, default="")
    data: Mapped[Any] = mapped_column(JSONType, nullable=True)
    deliveries: Mapped[Any] = mapped_column(JSONType, nullable=True)
    read_at: Mapped[_dt.datetime | None] = mapped_column(UTCDateTime(), nullable=True)


@dataclass
class Notification:
    title: str
    message: str = ""
    severity: str = "info"
    category: str = "general"
    data: dict[str, Any] = field(default_factory=dict)
    url: str = ""
    ts: _dt.datetime = field(default_factory=utcnow)


@dataclass
class DispatchResult:
    id: int | None
    deliveries: dict[str, str]


def _sev_index(s: str) -> int:
    try:
        return SEVERITIES.index(str(s).lower())
    except ValueError:
        return 0


def _slack_escape(s: str) -> str:
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def webhook_payload(n: Notification, fmt: str) -> dict[str, Any]:
    if fmt == "slack":
        text = f"*[{n.severity.upper()}] {_slack_escape(n.title)}*\n{_slack_escape(n.message)}"
        if n.url:
            text += f"\n<{_slack_escape(n.url)}|Details>"
        return {"text": text}
    if fmt == "teams":
        card: dict[str, Any] = {"@type": "MessageCard", "@context": "https://schema.org/extensions",
                                "summary": n.title[:200], "themeColor": SEV_COLORS.get(n.severity, "808080"),
                                "title": f"[{n.severity.upper()}] {n.title}", "text": n.message}
        if n.url:
            card["potentialAction"] = [{"@type": "OpenUri", "name": "Details",
                                        "targets": [{"os": "default", "uri": n.url}]}]
        return card
    return {"source": "webcheck-pro", "title": n.title, "message": n.message, "severity": n.severity,
            "category": n.category, "url": n.url, "data": n.data, "ts": n.ts.isoformat()}


class NotificationService:
    DEDUPE_WINDOW = 600.0

    def __init__(self, platform: "Platform", *, clock: Callable[[], float] = time.monotonic):
        self.platform = platform
        self.clock = clock
        self._desktop: list[Callable[[Notification], None]] = []
        self._sent: dict[str, collections.deque] = collections.defaultdict(collections.deque)
        self._recent: dict[tuple[str, str], float] = {}
        self._lock = threading.Lock()
        self.smtp_factory: Callable[..., Any] | None = None   # tests may inject an SMTP class
        self._clients: dict[tuple[str, bool], Any] = {}

    @property
    def settings(self):
        return self.platform.config.notifications

    # ----------------------------------------------------------- channels --
    def on_desktop(self, callback: Callable[[Notification], None]) -> None:
        self._desktop.append(callback)

    def remove_desktop(self, callback: Callable[[Notification], None]) -> None:
        if callback in self._desktop:
            self._desktop.remove(callback)

    def channels(self) -> list[str]:
        out = ["desktop"]
        if self.settings.smtp_host and self.settings.email_to:
            out.append("email")
        out += [f"webhook:{w['name']}" for w in self.settings.webhooks if w.get("name")]
        return out

    def _resolve_channels(self, n: Notification) -> list[str]:
        rules = self.settings.rules or DEFAULT_RULES
        available = self.channels()
        chosen: list[str] = []
        for rule in rules:
            if not fnmatch.fnmatchcase(n.category, str(rule.get("category", "*"))):
                continue
            if _sev_index(n.severity) < _sev_index(rule.get("min_severity", "info")):
                continue
            for ch in rule.get("channels", []):
                matches = [c for c in available if fnmatch.fnmatchcase(c, ch)]
                chosen.extend(m for m in matches if m not in chosen)
        if not self.settings.desktop and "desktop" in chosen:
            chosen.remove("desktop")
        return chosen

    # ----------------------------------------------------------- dispatch --
    def notify(self, title: str, message: str = "", *, severity: str = "info", category: str = "general",
               data: dict[str, Any] | None = None, url: str = "", channels: list[str] | None = None,
               actor: str = "system") -> DispatchResult:
        sev = str(severity).lower()
        if sev not in SEVERITIES:
            raise ValueError(f"severity must be one of {SEVERITIES}")
        n = Notification(title[:300], message[:20000], sev, category[:100], dict(data or {}), url)
        if not self.settings.enabled:
            return DispatchResult(None, {})
        targets = channels if channels is not None else self._resolve_channels(n)
        deliveries = {ch: self._deliver(ch, n) for ch in targets}
        with self.platform.db.session_scope() as s:
            rec = NotificationRecord(ts=n.ts, title=n.title, message=n.message, severity=sev, category=n.category,
                                     url=url, data=json.loads(json.dumps(n.data, default=str)), deliveries=deliveries)
            s.add(rec)
            s.flush()
            rid = rec.id
        self.platform.audit.record(actor, "notification.dispatch", "notification", str(rid),
                                   {"category": n.category, "severity": sev, "deliveries": deliveries})
        return DispatchResult(rid, deliveries)

    def _allowed(self, channel: str, n: Notification) -> str | None:
        """Rate limiting / de-duplication for external channels. Returns a skip reason or None."""
        if channel == "desktop":
            return None
        now = self.clock()
        with self._lock:
            key = (channel, hashlib.sha256(f"{n.title}\0{n.message}".encode()).hexdigest())
            last = self._recent.get(key)
            if last is not None and now - last < self.DEDUPE_WINDOW:
                return "duplicate"
            q = self._sent[channel]
            while q and now - q[0] > 3600:
                q.popleft()
            if len(q) >= self.settings.rate_limit_per_hour:
                return "rate_limited"
            q.append(now)
            self._recent[key] = now
        return None

    def _deliver(self, channel: str, n: Notification) -> str:
        skip = self._allowed(channel, n)
        if skip:
            return skip
        try:
            if channel == "desktop":
                self._send_desktop(n)
            elif channel == "email":
                self._send_email(n)
            elif channel.startswith("webhook:"):
                self._send_webhook(channel.split(":", 1)[1], n)
            else:
                return "error: unknown channel"
            return "sent"
        except Exception as e:  # noqa: BLE001 - delivery problems are reported, never raised
            log.warning("notification via %s failed: %s", channel, e)
            return f"error: {type(e).__name__}: {str(e)[:300]}"

    def _send_desktop(self, n: Notification) -> None:
        if not self._desktop:
            log.info("[notification] %s: %s - %s", n.severity.upper(), n.title, n.message[:500])
            return
        for cb in list(self._desktop):
            cb(n)

    def _send_email(self, n: Notification, to: list[str] | None = None) -> None:
        st = self.settings
        if not st.smtp_host:
            raise RuntimeError("SMTP is not configured (notifications.smtp_host)")
        recipients = to or st.email_to
        if not recipients:
            raise RuntimeError("no recipients configured (notifications.email_to)")
        msg = EmailMessage()
        msg["Subject"] = f"[WebCheck Pro][{n.severity.upper()}] {n.title}".replace("\n", " ")[:250]
        msg["From"] = st.smtp_from or st.smtp_username or "webcheck-pro@localhost"
        msg["To"] = ", ".join(recipients)
        body = f"{n.message}\n\nSeverity: {n.severity}\nCategory: {n.category}\nTime: {n.ts.isoformat()}\n"
        if n.url:
            body += f"Details: {n.url}\n"
        msg.set_content(body)
        ctx = ssl.create_default_context()
        password = self.platform.secrets.get(SMTP_PASSWORD_SECRET)
        if st.smtp_security == "ssl":
            factory = self.smtp_factory or smtplib.SMTP_SSL
            server = factory(st.smtp_host, st.smtp_port, timeout=st.smtp_timeout, context=ctx)
        else:
            factory = self.smtp_factory or smtplib.SMTP
            server = factory(st.smtp_host, st.smtp_port, timeout=st.smtp_timeout)
        try:
            if st.smtp_security == "starttls":
                server.starttls(context=ctx)
            if st.smtp_username:
                if not password:
                    raise RuntimeError(f"SMTP username set but secret {SMTP_PASSWORD_SECRET!r} missing")
                server.login(st.smtp_username, password)
            server.send_message(msg)
        finally:
            try:
                server.quit()
            except Exception:  # noqa: BLE001
                pass

    def _send_webhook(self, name: str, n: Notification) -> None:
        hook = next((w for w in self.settings.webhooks if w.get("name") == name), None)
        if hook is None:
            raise RuntimeError(f"unknown webhook {name!r}")
        body = json.dumps(webhook_payload(n, hook.get("format", "json")), default=str).encode("utf-8")
        headers = {"Content-Type": "application/json"}
        if hook.get("secret_name"):
            secret = self.platform.secrets.get(hook["secret_name"])
            if not secret:
                raise RuntimeError(f"webhook secret {hook['secret_name']!r} missing")
            headers["X-WCP-Signature"] = "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
        allow_private = bool(hook.get("allow_private"))
        key = (name, allow_private)
        with self._lock:
            client = self._clients.get(key)
            if client is None:
                client = self._clients[key] = self.platform.http.client(f"webhook:{name}",
                                                                        allow_private=allow_private or None)
        r = client.post(hook["url"], content=body, headers=headers, retries=2, deadline=30)
        r.raise_for_status()

    def test_send(self, channel: str) -> tuple[bool, str]:
        n = Notification("Test notification", "This is a test message from WebCheck Pro.", "info", "test")
        with self._lock:
            self._recent = {k: v for k, v in self._recent.items() if k[0] != channel}
        res = self._deliver(channel, n)
        self.platform.audit.record("system", "notification.test", "channel", channel, {"result": res})
        return res == "sent", res

    # ------------------------------------------------------ notification centre --
    def list(self, *, unread_only: bool = False, limit: int = 100) -> list[NotificationRecord]:
        with self.platform.db.session_scope(readonly=True) as s:
            q = select(NotificationRecord).order_by(NotificationRecord.id.desc()).limit(limit)
            if unread_only:
                q = q.where(NotificationRecord.read_at.is_(None))
            return list(s.execute(q).scalars())

    def mark_read(self, notification_id: int | None = None) -> int:
        with self.platform.db.session_scope() as s:
            q = update(NotificationRecord).where(NotificationRecord.read_at.is_(None))
            if notification_id is not None:
                q = q.where(NotificationRecord.id == notification_id)
            return s.execute(q.values(read_at=utcnow())).rowcount

    def purge(self, cutoff: _dt.datetime) -> int:
        from sqlalchemy import delete
        with self.platform.db.session_scope() as s:
            return s.execute(delete(NotificationRecord).where(NotificationRecord.ts < cutoff)).rowcount
