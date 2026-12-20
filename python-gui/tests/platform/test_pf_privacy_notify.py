import datetime as dt
import hashlib
import hmac
import json
import socketserver
import threading

import httpx
import pytest
from sqlalchemy import String, select
from sqlalchemy.orm import Mapped, mapped_column

from webcheck_pro.platform.db import Base, utcnow
from webcheck_pro.platform.migrations import MigrationRegistry, create_tables
from webcheck_pro.platform.privacy import (Provenance, ProvenanceMixin, VerificationStatus, detect_sensitive,
                                           redact)


# --------------------------------------------------------------- redaction --
def test_detect_and_redact():
    text = ("Contact jane.doe@example.com or +1 (555) 123-4567. Card 4111 1111 1111 1111, bad 4111 1111 1111 1112. "
            "SSN 123-45-6789, NI AB123456C, IBAN GB82 WEST 1234 5698 7654 32. Date 2024-01-15, IP 192.168.1.1.")
    kinds = sorted({m.kind for m in detect_sensitive(text)})
    assert kinds == ["credit_card", "email", "iban", "phone", "uk_nino", "us_ssn"]
    out = redact(text)
    for secret in ("jane.doe@example.com", "4111 1111 1111 1111", "123-45-6789", "AB123456C", "GB82 WEST", "555"):
        assert secret not in out
    assert "4111 1111 1111 1112" in out          # fails Luhn -> not a card
    assert "2024-01-15" in out and "192.168.1.1" in out
    assert redact("mail a@b.co", kinds=["phone"]) == "mail a@b.co"
    assert redact("") == ""


def test_redaction_is_linear_on_hostile_input():
    import time
    hostile = ("1-" * 50_000) + "@" + ("a." * 50_000)
    t = time.perf_counter()
    redact(hostile)
    assert time.perf_counter() - t < 5


def test_provenance():
    p = Provenance("sec_edgar", "https://www.sec.gov/x", method="api", reliability=0.95)
    d = p.to_dict()
    assert Provenance.from_dict(d) == p
    with pytest.raises(ValueError):
        Provenance("x", reliability=1.5)
    assert VerificationStatus("verified") is VerificationStatus.VERIFIED


class _Fact(ProvenanceMixin, Base):
    __tablename__ = "test_facts"
    id: Mapped[int] = mapped_column(primary_key=True)
    subject: Mapped[str] = mapped_column(String(100))
    created: Mapped[dt.datetime] = mapped_column(default=utcnow)


@pytest.fixture
def facts(platform):
    reg = MigrationRegistry()
    reg.register("testfacts", 1, [create_tables(_Fact)])
    reg.migrate(platform.db.engine)
    return platform


def test_retention_purge(facts):
    p = facts
    old = utcnow() - dt.timedelta(days=100)
    with p.db.session_scope() as s:
        f = _Fact(id=1, subject="Acme", created=old)
        f.set_provenance(Provenance("demo", "https://x", reliability=0.7))
        s.add_all([f, _Fact(id=2, subject="Globex")])

    def purge_facts(platform, cutoff):
        from sqlalchemy import delete
        with platform.db.session_scope() as s:
            return s.execute(delete(_Fact).where(_Fact.created < cutoff)).rowcount
    p.privacy.register_retention_handler("test_facts", purge_facts, "demo facts")
    p.config.privacy.retention_days["test_facts"] = 30
    res = p.privacy.purge_expired()
    assert res["test_facts"] == 1
    with p.db.session_scope(readonly=True) as s:
        rows = s.execute(select(_Fact)).scalars().all()
        assert [r.subject for r in rows] == ["Globex"]
        assert rows[0].verification == "unconfirmed"
    p.config.privacy.retention_days["test_facts"] = 0          # keep forever -> handler not run
    assert "test_facts" not in p.privacy.purge_expired()
    assert p.privacy.retention_types()["test_facts"]["description"] == "demo facts"
    # retention job via the queue
    p.config.privacy.retention_days["test_facts"] = 30
    jid = p.jobs.enqueue("privacy.retention_purge")
    from webcheck_pro.platform.worker import Worker
    Worker(p).run_until_idle(10)
    assert p.jobs.get(jid).status == "succeeded" and "test_facts" in p.jobs.get(jid).result


def test_erasure_request_workflow(facts):
    p = facts
    with p.db.session_scope() as s:
        s.add_all([_Fact(id=1, subject="John Example"), _Fact(id=2, subject="Acme")])
    p.privacy.record_consent("John Example", "contact", source="manual", evidence="signed form")

    def erase(session, req):
        from sqlalchemy import delete
        return session.execute(delete(_Fact).where(_Fact.subject == req.subject)).rowcount

    def access(session, req):
        return [{"id": f.id, "subject": f.subject} for f in
                session.execute(select(_Fact).where(_Fact.subject == req.subject)).scalars()]

    def broken(session, req):
        raise RuntimeError("downstream unavailable")
    p.privacy.register_erasure_handler("test_facts", erase)
    p.privacy.register_access_handler("test_facts", access)
    a = p.privacy.submit_request("access", "John Example", requested_by="dpo")
    r = p.privacy.execute_request(a, actor="dpo")
    assert r.status == "completed" and r.result["test_facts"] == [{"id": 1, "subject": "John Example"}]
    e = p.privacy.submit_request("erasure", "John Example", identifiers={"name": "John Example"}, requested_by="dpo")
    r = p.privacy.execute_request(e, actor="dpo")
    assert r.status == "completed" and r.result["test_facts"] == {"affected": 1}
    assert r.result["privacy_consents"] == {"affected": 1}
    assert not p.privacy.has_consent("John Example", "contact")
    with pytest.raises(ValueError):
        p.privacy.execute_request(e)
    p.privacy.register_erasure_handler("zz_broken", broken)
    e2 = p.privacy.submit_request("erasure", "Acme")
    r2 = p.privacy.execute_request(e2)
    assert r2.status == "partial" and "error" in r2.result["zz_broken"] and r2.result["test_facts"] == {"affected": 1}
    rj = p.privacy.submit_request("correction", "Someone", details="wrong employer")
    p.privacy.reject_request(rj, "identity not verified", actor="dpo")
    assert p.privacy.get_request(rj).status == "rejected"
    assert {x.id for x in p.privacy.list_requests("completed")} == {a, e}
    assert p.audit.query(action="privacy.request_erasure")


def test_consent_lifecycle(platform):
    pv = platform.privacy
    pv.record_consent("org:acme", "newsletter", source="web", expires_at=utcnow() + dt.timedelta(days=1))
    assert pv.has_consent("org:acme", "newsletter")
    assert pv.has_consent("org:acme", "newsletter", source="web")
    assert not pv.has_consent("org:acme", "newsletter", source="phone")
    assert not pv.has_consent("org:acme", "newsletter", at=utcnow() + dt.timedelta(days=2))
    assert pv.revoke_consent("org:acme", "newsletter") == 1
    assert not pv.has_consent("org:acme", "newsletter")
    assert len(pv.list_consents("org:acme")) == 1


# ----------------------------------------------------------- notifications --
class _SMTPHandler(socketserver.StreamRequestHandler):
    def handle(self):
        srv = self.server
        self.wfile.write(b"220 stub ESMTP\r\n")
        data_mode, lines = False, []
        while True:
            line = self.rfile.readline()
            if not line:
                return
            if data_mode:
                if line in (b".\r\n", b".\n"):
                    srv.messages.append(b"".join(lines).decode("utf-8", "replace"))
                    data_mode, lines = False, []
                    self.wfile.write(b"250 queued\r\n")
                else:
                    lines.append(line)
                continue
            cmd = line.strip().upper()
            if cmd.startswith(b"EHLO") or cmd.startswith(b"HELO"):
                self.wfile.write(b"250-stub\r\n250 8BITMIME\r\n")
            elif cmd.startswith(b"MAIL") or cmd.startswith(b"RCPT") or cmd.startswith(b"RSET") or cmd.startswith(b"NOOP"):
                srv.envelope.append(cmd.decode())
                self.wfile.write(b"250 ok\r\n")
            elif cmd == b"DATA":
                data_mode = True
                self.wfile.write(b"354 go\r\n")
            elif cmd == b"QUIT":
                self.wfile.write(b"221 bye\r\n")
                return
            else:
                self.wfile.write(b"502 no\r\n")


@pytest.fixture
def smtp_server():
    srv = socketserver.ThreadingTCPServer(("127.0.0.1", 0), _SMTPHandler)
    srv.daemon_threads = True
    srv.messages, srv.envelope = [], []
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    yield srv
    srv.shutdown()
    srv.server_close()


def test_email_via_local_smtp(sqlite_platform, smtp_server):
    p = sqlite_platform
    n = p.config.notifications
    n.smtp_host, n.smtp_port, n.smtp_security = "127.0.0.1", smtp_server.server_address[1], "none"
    n.smtp_from, n.email_to = "wcp@example.org", ["soc@example.org"]
    res = p.notifications.notify("KEV match", "CVE-2024-1 affects host-1", severity="critical", category="vuln.kev")
    assert res.deliveries == {"desktop": "sent", "email": "sent"}
    assert len(smtp_server.messages) == 1 and "CVE-2024-1" in smtp_server.messages[0]
    assert "Subject: [WebCheck Pro][CRITICAL] KEV match" in smtp_server.messages[0]
    res = p.notifications.notify("KEV match", "CVE-2024-1 affects host-1", severity="critical", category="vuln.kev")
    assert res.deliveries["email"] == "duplicate"
    low = p.notifications.notify("FYI", "minor", severity="low")
    assert low.deliveries == {"desktop": "sent"}
    ok, detail = p.notifications.test_send("email")
    assert ok and detail == "sent" and len(smtp_server.messages) == 2


def test_email_starttls_login_with_fake_smtp(sqlite_platform):
    p = sqlite_platform
    events = []

    class FakeSMTP:
        def __init__(self, host, port, timeout=None, context=None):
            events.append(("connect", host, port))

        def starttls(self, context=None):
            events.append(("starttls",))

        def login(self, user, pw):
            events.append(("login", user, pw))

        def send_message(self, msg):
            events.append(("send", msg["To"]))

        def quit(self):
            events.append(("quit",))
    n = p.config.notifications
    n.smtp_host, n.smtp_username, n.email_to = "smtp.example.org", "bot", ["a@example.org", "b@example.org"]
    p.notifications.smtp_factory = FakeSMTP
    ok, detail = p.notifications.test_send("email")
    assert not ok and "smtp_password" in detail          # password secret missing
    p.secrets.set("notifications.smtp_password", "pw123")
    ok, _ = p.notifications.test_send("email")
    assert ok
    assert ("starttls",) in events and ("login", "bot", "pw123") in events
    assert ("send", "a@example.org, b@example.org") in events


def test_webhooks_formats_signing_rules_and_rate_limit(tmp_path):
    from webcheck_pro.platform.services import Platform
    got = []

    def handler(req):
        got.append((req.url.host, dict(req.headers), json.loads(req.content), req.content))
        return httpx.Response(500 if req.url.host == "broken.example" else 200)
    p = Platform.for_testing(tmp_path, transport=httpx.MockTransport(handler))
    try:
        n = p.config.notifications
        n.webhooks = [{"name": "generic", "url": "https://hooks.example/in", "format": "json", "secret_name": "wh.key"},
                      {"name": "slack", "url": "https://slack.example/x", "format": "slack"},
                      {"name": "teams", "url": "https://teams.example/x", "format": "teams"},
                      {"name": "broken", "url": "https://broken.example/x"}]
        n.rules = [{"category": "vuln.*", "min_severity": "high", "channels": ["webhook:*"]},
                   {"category": "*", "min_severity": "info", "channels": ["desktop"]}]
        n.rate_limit_per_hour = 2
        p.secrets.set("wh.key", "s3cret")
        seen = []
        p.notifications.on_desktop(seen.append)
        res = p.notifications.notify("New <critical> CVE", "a & b", severity="high", category="vuln.cve",
                                     url="https://nvd.example/CVE", data={"cve": "CVE-2024-9"})
        d = res.deliveries
        assert d["webhook:generic"] == d["webhook:slack"] == d["webhook:teams"] == d["desktop"] == "sent"
        assert d["webhook:broken"].startswith("error")
        hosts = {h: (hd, body) for h, hd, body, _ in got}
        hd, body = hosts["hooks.example"]
        assert body["data"] == {"cve": "CVE-2024-9"} and body["severity"] == "high"
        assert hd["x-wcp-signature"].startswith("sha256=")
        assert "&lt;critical&gt;" in hosts["slack.example"][1]["text"] and "&amp;" in hosts["slack.example"][1]["text"]
        assert hosts["teams.example"][1]["@type"] == "MessageCard"
        assert seen and seen[0].title == "New <critical> CVE"
        # signature verifies against the exact body bytes
        raw_body = [r for r in got if r[0] == "hooks.example"][0][3]
        expected = hmac.new(b"s3cret", raw_body, hashlib.sha256).hexdigest()
        assert hd["x-wcp-signature"] == "sha256=" + expected
        other = p.notifications.notify("Info", "x", severity="info", category="vuln.cve")
        assert other.deliveries == {"desktop": "sent"}
        p.notifications.notify("Second", "y", severity="critical", category="vuln.x")
        third = p.notifications.notify("Third", "z", severity="critical", category="vuln.x")
        assert third.deliveries["webhook:slack"] == "rate_limited"
        assert [r.title for r in p.notifications.list(limit=2)] == ["Third", "Second"]
        assert p.notifications.mark_read() == 4 and p.notifications.list(unread_only=True) == []
        assert p.audit.query(action="notification.dispatch")
    finally:
        p.close()
