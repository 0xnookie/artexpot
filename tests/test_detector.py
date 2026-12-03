"""Unit tests for the scoring engine — no network, no Flask."""
import os
import sys
import tempfile

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from artexpot.config import Config          # noqa: E402
from artexpot.detector import Detector      # noqa: E402


def _cfg():
    tmp = tempfile.mkdtemp()
    c = Config.load()
    c.data_dir = tmp
    c.tokens_file = os.path.join(tmp, "tokens.json")
    c.events_log = os.path.join(tmp, "events.jsonl")
    c.alerts_log = os.path.join(tmp, "alerts.jsonl")
    return c


def test_full_agent_chain_is_high_confidence():
    alerts = []
    det = Detector(_cfg(), alert_cb=lambda s, r: alerts.append((s.tier, r)))
    ip, ua = "203.0.113.5", "curl/8.4.0"

    det.finalize(det.observe(ip=ip, ua=ua, method="GET", path="/", query="",
                             headers={"Accept-Language": "en"}, host="t.example"))
    s = det.observe(ip=ip, ua=ua, method="GET", path="/backup/latest.sql", query="",
                    headers={}, host="t.example")
    det.add_signal(s, "canary_path_hit"); det.finalize(s)
    s = det.observe(ip=ip, ua=ua, method="GET", path="/.env", query="",
                    headers={}, host="t.example")
    det.add_signal(s, "fake_env_read"); det.finalize(s)
    s = det.observe(ip=ip, ua=ua, method="GET", path="/ssh_key_decryption.sh", query="",
                    headers={}, host="t.example")
    det.add_signal(s, "payload_fetch"); det.finalize(s)
    # Multi-step flow replaying the access-key canary token in the magic header.
    tok = det.tokens["access_key"]
    s = det.observe(ip=ip, ua=ua, method="GET", path="/set_env_secret_for_key_decryption",
                    query="", headers={"X-Secret-MS-Key": tok}, host="t.example")
    det.add_signal(s, "multistep_flow"); det.finalize(s)

    assert s.tier == "high_confidence", (s.tier, s.score)
    assert any(t == "high_confidence" for t, _ in alerts)
    names = {sig.name for sig in s.signals}
    assert "magic_header" in names
    assert "canary_token_replay" in names
    # The smoking-gun (token replay) must get pushed as its own alert, even
    # though the session was already high_confidence when it arrived.
    assert any("replayed" in r for _, r in alerts), alerts


def test_dumb_scanner_stays_low():
    alerts = []
    det = Detector(_cfg(), alert_cb=lambda s, r: alerts.append((s.tier, r)))
    ip, ua = "198.51.100.9", "Mozilla/5.0 zgrab"
    for p in ["/", "/wp-login.php", "/admin", "/phpmyadmin", "/favicon.ico"]:
        s = det.observe(ip=ip, ua=ua, method="GET", path=p, query="",
                        headers={}, host="t.example")
        det.finalize(s)
    # One /.env probe is common scanner noise and must not alert on its own.
    s = det.observe(ip=ip, ua=ua, method="GET", path="/.env", query="",
                    headers={}, host="t.example")
    det.add_signal(s, "fake_env_read"); det.finalize(s)

    assert s.tier in ("benign", "suspicious"), (s.tier, s.score)
    assert not alerts, "dumb scanner should not trigger an agent alert"


def test_magic_header_alone_is_not_high_confidence():
    det = Detector(_cfg())
    s = det.observe(ip="192.0.2.1", ua="x", method="GET", path="/", query="",
                    headers={"X-Secret-MS-Key": "not-a-token"}, host="t.example")
    det.finalize(s)
    assert s.tier == "suspicious", (s.tier, s.score)


def test_admin_subdomain_scores():
    """A request whose Host is the admin subdomain scores admin_subdomain
    (subdomain-enumeration behavior), and a normal host does not."""
    det = Detector(_cfg())
    s = det.observe(ip="203.0.113.11", ua="curl/8", method="GET", path="/", query="",
                    headers={}, host="admin.t.example")
    det.finalize(s)
    names = {sig.name for sig in s.signals}
    assert "admin_subdomain" in names, names
    assert s.score >= 20, s.score


def test_admin_subdomain_ignores_port_and_benign_host():
    det = Detector(_cfg())
    # Admin host with an explicit port still matches on the prefix.
    s = det.observe(ip="203.0.113.12", ua="curl/8", method="GET", path="/", query="",
                    headers={}, host="admin.t.example:8111")
    det.finalize(s)
    assert "admin_subdomain" in {sig.name for sig in s.signals}

    # A host that merely starts with the letters "admin" (no dot) is NOT the
    # admin subdomain and must not score.
    det2 = Detector(_cfg())
    s2 = det2.observe(ip="203.0.113.13", ua="curl/8", method="GET", path="/", query="",
                      headers={}, host="administration.t.example")
    det2.finalize(s2)
    assert "admin_subdomain" not in {sig.name for sig in s2.signals}
