"""Opt-in firewall-drop responder for ArtexPot.

This is the only part of ArtexPot that *acts* on the network rather than just
observing it, so it is deliberately conservative:

  - Defence only. It runs an operator-chosen block command that DROPS traffic
    from a confirmed-malicious source. It never attacks, scans, or calls back.
  - Disabled by default (`responder_enabled = false`).
  - Dry-run by default even once enabled (`responder_dry_run = true`): it logs
    the exact command it WOULD run to `data/responses.jsonl` and executes
    nothing. The command runs only when BOTH `responder_enabled` is true AND
    `responder_dry_run` is false.
  - The block command is a configurable template with an `{ip}` placeholder, so
    the operator picks their own mechanism (fail2ban / ipset / nftables /
    `netsh advfirewall` / ...). Nothing is hardcoded.
  - Loopback and RFC1918/private/link-local IPs are never blocked (blocking
    them could wall off the operator, a proxy, or internal scanners).
  - Each source IP is actioned at most once (dedup), so repeat alerts from the
    same agent do not spawn duplicate firewall rules.

It is wired as an additional alert callback alongside the normal Alerter, and
only engages when a session reaches the `high_confidence` tier.
"""
from __future__ import annotations

import ipaddress
import json
import logging
import os
import shlex
import subprocess
import threading
import time
from typing import Any, Optional

log = logging.getLogger("artexpot.responder")


class FirewallResponder:
    """Blocks confirmed high-confidence source IPs via an operator-chosen command.

    Call the instance like a function: ``responder(session, reason)``. It is
    safe to register as an alert callback — it decides for itself whether the
    session and IP warrant action, and swallows nothing silently (every
    decision, including skips, is auditable in the responses log)."""

    def __init__(self, cfg):
        self.cfg = cfg
        self._actioned: set[str] = set()   # IPs we've already handled (dedup)
        self._lock = threading.Lock()
        os.makedirs(os.path.dirname(cfg.responses_log) or ".", exist_ok=True)

    # --- safety predicates -------------------------------------------------
    @staticmethod
    def _is_unblockable_ip(ip: str) -> bool:
        """True for IPs we must never block: loopback, private/RFC1918,
        link-local, or anything we can't parse as a real global address."""
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            # Unparseable (e.g. "0.0.0.0", a hostname, or a spoofed value) —
            # refuse to act rather than feed garbage to a firewall command.
            return True
        return (addr.is_loopback or addr.is_private or addr.is_link_local
                or addr.is_multicast or addr.is_reserved or addr.is_unspecified)

    # --- audit log ---------------------------------------------------------
    def _record(self, *, action: str, ip: str, reason: str, command: str,
                executed: bool, detail: str = "") -> None:
        rec: dict[str, Any] = {
            "type": "artexpot_response",
            "ts": time.time(),
            "iso": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "action": action,          # "block" | "dry_run" | "skip" | "error"
            "executed": executed,      # did we actually run the command?
            "remote_ip": ip,
            "reason": reason,
            "command": command,
            "dry_run": self.cfg.responder_dry_run,
            "enabled": self.cfg.responder_enabled,
            "detail": detail,
        }
        try:
            with open(self.cfg.responses_log, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(rec) + "\n")
        except OSError as exc:  # pragma: no cover
            log.error("failed to write responses log: %s", exc)

    # --- callback entry point ----------------------------------------------
    def __call__(self, session, reason: str) -> None:
        # Only the strongest tier triggers an active response. Lower-tier alerts
        # (likely_agent) still log + alert via the Alerter, but never block.
        if session.tier != "high_confidence":
            return
        if not self.cfg.responder_enabled:
            # Not even dry-run: the responder is entirely off.
            return

        ip = session.remote_ip
        command_template = self.cfg.responder_block_command

        with self._lock:
            if ip in self._actioned:
                return  # already handled this source; don't duplicate rules
            # Reserve the IP up-front so concurrent alerts can't double-fire.
            self._actioned.add(ip)

        # Never block ourselves or internal ranges, even when fully armed.
        if self._is_unblockable_ip(ip):
            self._record(action="skip", ip=ip, reason=reason, command="",
                         executed=False, detail="loopback/private/unparseable IP — never blocked")
            log.info("responder: skipping unblockable IP %s", ip)
            return

        if not command_template:
            self._record(action="skip", ip=ip, reason=reason, command="",
                         executed=False, detail="no responder_block_command configured")
            log.warning("responder enabled but responder_block_command is empty; nothing to run")
            return

        command = command_template.replace("{ip}", ip)

        # Dry-run: log the command we WOULD run, execute nothing.
        if self.cfg.responder_dry_run:
            self._record(action="dry_run", ip=ip, reason=reason, command=command,
                         executed=False, detail="dry-run: command NOT executed")
            log.warning("responder DRY-RUN would block %s via: %s", ip, command)
            return

        # Fully armed: enabled AND dry_run disabled. Execute the block command.
        self._execute(ip, reason, command)

    # --- execution ---------------------------------------------------------
    def _execute(self, ip: str, reason: str, command: str) -> None:
        """Run the operator's block command. We never build a shell string from
        the IP ourselves (the IP is validated as a real global address above and
        split via shlex), so there's no shell-injection surface here."""
        try:
            argv = shlex.split(command, posix=(os.name != "nt"))
            proc = subprocess.run(argv, capture_output=True, text=True, timeout=15)
            ok = proc.returncode == 0
            detail = f"rc={proc.returncode}"
            if proc.stderr.strip():
                detail += f" stderr={proc.stderr.strip()[:300]}"
            self._record(action="block" if ok else "error", ip=ip, reason=reason,
                         command=command, executed=True, detail=detail)
            if ok:
                log.warning("responder BLOCKED %s via: %s", ip, command)
            else:
                log.error("responder block command failed for %s: %s", ip, detail)
        except Exception as exc:
            # A failed block must never take the honeypot down.
            self._record(action="error", ip=ip, reason=reason, command=command,
                         executed=True, detail=f"exception: {exc}")
            log.error("responder block command raised for %s: %s", ip, exc)


def compose_alert_callbacks(*callbacks: Optional[Any]):
    """Return a single callback that fans a (session, reason) alert out to each
    provided callback in order. Used to run the Alerter and the responder off the
    detector's single `alert_cb` hook. A failure in one must not block the rest."""
    live = [cb for cb in callbacks if cb is not None]

    def _fanout(session, reason: str) -> None:
        for cb in live:
            try:
                cb(session, reason)
            except Exception as exc:  # pragma: no cover - defensive
                log.error("alert callback %r failed: %s", getattr(cb, "__name__", cb), exc)

    return _fanout
