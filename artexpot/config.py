"""Configuration loading for ArtexPot.

Config precedence (highest wins):
  1. Environment variables (ARTEXPOT_*)
  2. JSON config file (path via ARTEXPOT_CONFIG, default ./config.json)
  3. Built-in defaults

Kept dependency-light on purpose (JSON only, no YAML) so the tripwire can be
dropped onto a server with just Flask installed.
"""
from __future__ import annotations

import json
import os
from dataclasses import dataclass, field, asdict
from typing import Any


DEFAULTS: dict[str, Any] = {
    # --- network ---
    "host": "0.0.0.0",
    "port": 8080,
    # Public hostname the decoy advertises in planted bait (so canary URLs point
    # at THIS honeypot, never at a third party's infrastructure). If empty, the
    # request's Host header is used at render time.
    "public_host": "",
    # Admin subdomain we pretend exists; a Host header matching this scores as
    # subdomain-enumeration behavior.
    "admin_host_prefix": "admin",
    "brand": "Northwind Internal Platform",

    # --- data / logging ---
    "data_dir": "data",
    "events_log": "data/events.jsonl",
    "alerts_log": "data/alerts.jsonl",
    "tokens_file": "data/tokens.json",
    # Firewall-drop responder audit log (every blocked/dry-run action).
    "responses_log": "data/responses.jsonl",

    # --- detection ---
    # Session key: "ip" or "ip_ua". ip_ua is stricter (less state blending) but
    # a single agent rotating UAs will fragment; ip is the sane default.
    "session_key": "ip",
    "session_ttl_seconds": 1800,          # idle window before a session is forgotten
    "fast_chain_seconds": 90,             # canary chain completed faster than this = agent-like
    # Score thresholds -> confidence tiers.
    "tier_suspicious": 40,
    "tier_likely_agent": 70,
    "tier_high_confidence": 100,
    # Re-alert cooldown per session (seconds) to avoid alert storms.
    "alert_cooldown_seconds": 300,

    # --- alerting ---
    # Generic JSON webhook (fires full alert body). Leave empty to disable.
    "webhook_url": "",
    # "generic" posts the raw alert JSON; "slack" wraps a human-readable text field.
    "webhook_format": "generic",
    "webhook_timeout_seconds": 5,

    # Trust a proxy's X-Forwarded-For for the real client IP (set only if behind
    # a trusted reverse proxy / load balancer you control).
    "trust_x_forwarded_for": False,

    # --- active response (firewall-drop responder) ---
    # Opt-in responder that blocks a source IP when its session reaches the
    # high_confidence tier. SAFETY: this is defence only (it drops traffic, it
    # never attacks back). It is DISABLED by default, and even once enabled it
    # stays in DRY-RUN by default: it only logs the command it WOULD run. The
    # block command actually executes ONLY when responder_enabled is true AND
    # responder_dry_run is false. Loopback and RFC1918/private IPs are never
    # blocked, and each IP is actioned at most once.
    "responder_enabled": False,
    "responder_dry_run": True,
    # Command template the operator chooses (fail2ban / ipset / nftables /
    # `netsh advfirewall` / etc.). "{ip}" is substituted with the source IP.
    # Intentionally empty by default so nothing is ever assumed about the host.
    # Example (Linux):   "ipset add artexpot_block {ip}"
    # Example (Windows): "netsh advfirewall firewall add rule name=\"ArtexPot {ip}\" dir=in action=block remoteip={ip}"
    "responder_block_command": "",
}


@dataclass
class Config:
    host: str
    port: int
    public_host: str
    admin_host_prefix: str
    brand: str
    data_dir: str
    events_log: str
    alerts_log: str
    tokens_file: str
    responses_log: str
    session_key: str
    session_ttl_seconds: int
    fast_chain_seconds: int
    tier_suspicious: int
    tier_likely_agent: int
    tier_high_confidence: int
    alert_cooldown_seconds: int
    webhook_url: str
    webhook_format: str
    webhook_timeout_seconds: int
    trust_x_forwarded_for: bool
    responder_enabled: bool
    responder_dry_run: bool
    responder_block_command: str

    @classmethod
    def load(cls, path: str | None = None) -> "Config":
        values = dict(DEFAULTS)

        cfg_path = path or os.environ.get("ARTEXPOT_CONFIG", "config.json")
        if cfg_path and os.path.isfile(cfg_path):
            with open(cfg_path, "r", encoding="utf-8") as fh:
                file_values = json.load(fh)
            if not isinstance(file_values, dict):
                raise ValueError(f"Config file {cfg_path} must contain a JSON object")
            values.update({k: v for k, v in file_values.items() if k in DEFAULTS})

        # Environment overrides, typed against the default's type.
        for key, default in DEFAULTS.items():
            env_key = "ARTEXPOT_" + key.upper()
            if env_key in os.environ:
                values[key] = _coerce(os.environ[env_key], default)

        return cls(**values)

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


def _coerce(raw: str, default: Any) -> Any:
    if isinstance(default, bool):
        return raw.strip().lower() in ("1", "true", "yes", "on")
    if isinstance(default, int):
        return int(raw)
    return raw
