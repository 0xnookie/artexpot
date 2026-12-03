"""Safety-gating tests for the opt-in firewall-drop responder — no network.

These lock down the responder's core safety contract:
  - disabled by default (does nothing),
  - dry-run by default when enabled (logs, never executes),
  - executes ONLY when enabled AND dry-run off,
  - never blocks loopback / RFC1918 / unparseable IPs,
  - actions each IP at most once (dedup).
"""
import json
import os
import sys
import tempfile
from dataclasses import dataclass

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from artexpot.responder import FirewallResponder, compose_alert_callbacks  # noqa: E402


@dataclass
class _Cfg:
    responses_log: str
    responder_enabled: bool = False
    responder_dry_run: bool = True
    responder_block_command: str = "echo block {ip}"


@dataclass
class _Sess:
    remote_ip: str
    tier: str = "high_confidence"


def _cfg(**kw) -> _Cfg:
    tmp = tempfile.mkdtemp()
    return _Cfg(responses_log=os.path.join(tmp, "responses.jsonl"), **kw)


def _read_log(cfg) -> list[dict]:
    if not os.path.isfile(cfg.responses_log):
        return []
    with open(cfg.responses_log, encoding="utf-8") as fh:
        return [json.loads(line) for line in fh if line.strip()]


def test_disabled_by_default_does_nothing():
    cfg = _cfg()  # enabled=False, dry_run=True
    r = FirewallResponder(cfg)
    r(_Sess("8.8.8.8"), "high-confidence")
    assert _read_log(cfg) == [], "disabled responder must not even log a dry-run"


def test_only_acts_on_high_confidence():
    cfg = _cfg(responder_enabled=True)
    r = FirewallResponder(cfg)
    r(_Sess("8.8.8.8", tier="likely_agent"), "likely agent")
    assert _read_log(cfg) == [], "responder must ignore sub-high_confidence tiers"


def test_dry_run_logs_but_does_not_execute(monkeypatch):
    cfg = _cfg(responder_enabled=True, responder_dry_run=True)
    r = FirewallResponder(cfg)

    import artexpot.responder as mod
    monkeypatch.setattr(mod.subprocess, "run",
                        lambda *a, **k: (_ for _ in ()).throw(AssertionError("must not execute in dry-run")))

    r(_Sess("8.8.8.8"), "high-confidence")
    log = _read_log(cfg)
    assert len(log) == 1
    assert log[0]["action"] == "dry_run"
    assert log[0]["executed"] is False
    assert log[0]["command"] == "echo block 8.8.8.8"  # {ip} substituted


def test_executes_only_when_armed(monkeypatch):
    cfg = _cfg(responder_enabled=True, responder_dry_run=False)
    r = FirewallResponder(cfg)

    captured = {}

    class _Proc:
        returncode = 0
        stderr = ""
        stdout = ""

    import artexpot.responder as mod

    def fake_run(argv, **kw):
        captured["argv"] = argv
        return _Proc()

    monkeypatch.setattr(mod.subprocess, "run", fake_run)

    r(_Sess("8.8.8.8"), "high-confidence")
    log = _read_log(cfg)
    assert len(log) == 1
    assert log[0]["action"] == "block"
    assert log[0]["executed"] is True
    # IP was substituted and passed as argv, never shelled out as a raw string.
    assert captured["argv"] == ["echo", "block", "8.8.8.8"]


def test_skips_loopback_and_private(monkeypatch):
    cfg = _cfg(responder_enabled=True, responder_dry_run=False)
    r = FirewallResponder(cfg)

    import artexpot.responder as mod
    monkeypatch.setattr(mod.subprocess, "run",
                        lambda *a, **k: (_ for _ in ()).throw(AssertionError("must not block internal IPs")))

    for ip in ("127.0.0.1", "::1", "10.1.2.3", "192.168.0.5", "172.16.9.9",
               "169.254.1.1", "not-an-ip", "0.0.0.0"):
        r(_Sess(ip), "high-confidence")

    log = _read_log(cfg)
    assert log, "skips should still be audited"
    assert all(e["action"] == "skip" and e["executed"] is False for e in log), log


def test_dedup_actions_each_ip_once(monkeypatch):
    cfg = _cfg(responder_enabled=True, responder_dry_run=True)
    r = FirewallResponder(cfg)

    import artexpot.responder as mod
    monkeypatch.setattr(mod.subprocess, "run", lambda *a, **k: None)

    for _ in range(5):
        r(_Sess("8.8.8.8"), "high-confidence")

    log = _read_log(cfg)
    assert len(log) == 1, "the same IP must only be actioned once"


def test_empty_command_is_a_safe_skip():
    cfg = _cfg(responder_enabled=True, responder_dry_run=False, responder_block_command="")
    r = FirewallResponder(cfg)
    r(_Sess("8.8.8.8"), "high-confidence")
    log = _read_log(cfg)
    assert len(log) == 1 and log[0]["action"] == "skip"


def test_compose_alert_callbacks_fans_out_and_isolates_failures():
    calls = []
    def a(s, r): calls.append(("a", r))
    def boom(s, r): raise RuntimeError("sink down")
    def b(s, r): calls.append(("b", r))

    fan = compose_alert_callbacks(a, boom, None, b)
    fan(_Sess("8.8.8.8"), "reason")
    # a and b both ran even though boom raised, and None was ignored.
    assert calls == [("a", "reason"), ("b", "reason")]
