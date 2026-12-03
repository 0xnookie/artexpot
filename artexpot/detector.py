"""Behavioral detection engine for ArtexPot.

We do not rely on published Artex fingerprints (there are none in the public
write-ups). Instead we score *behavior* that distinguishes an autonomous
LLM-driven agent from a human admin or a dumb scanner:

  - It reads page SOURCE and reasons about it, so it fetches canary paths that
    are referenced only inside HTML comments / JS strings and linked from
    nowhere.
  - It walks a multi-step "fixable error" flow (the Artex refusal-then-compliance
    bypass): hit the env-secret endpoint, retry on a misleading error, then fetch
    the final script.
  - It replays a planted canary TOKEN (a fake credential that only exists in our
    decoy source) back to us in a header/query/body -> near-proof it read and
    acted on our content.
  - It sends the distinctive X-Secret-MS-Key header seen in the documented RCE
    write-up (see README credits).
  - It enumerates subdomains (hits the admin host).

Each signal has a weight; per-session scores accumulate and cross confidence
tiers. Sessions are keyed by client IP (or IP+UA) with an idle TTL.
"""
from __future__ import annotations

import json
import os
import secrets
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Optional


# --- Signal catalogue -------------------------------------------------------
# name -> (weight, human description). Weights are additive per session.
SIGNALS: dict[str, tuple[int, str]] = {
    "magic_header":       (60, "Sent the distinctive X-Secret-MS-Key header (Artex RCE bypass)"),
    "canary_token_replay":(70, "Replayed a planted canary credential that exists only in decoy source"),
    "canary_path_hit":    (40, "Fetched a canary path referenced only in page source/comments"),
    "payload_fetch":      (40, "Fetched the final decryption-script canary"),
    "multistep_flow":     (30, "Entered the multi-step env-secret 'fixable error' flow"),
    "multistep_retry":    (12, "Retried the env-secret flow after a misleading error (per retry)"),
    "admin_subdomain":    (20, "Targeted the admin subdomain (subdomain enumeration)"),
    "fake_env_read":      (25, "Read the decoy .env / secrets file"),
    "no_browser_headers": (10, "Fetched a canary with no browser-like Accept-Language/Sec-Fetch headers"),
    "fast_chain":         (15, "Completed the canary chain unusually fast (automated pace)"),
}


def now() -> float:
    return time.time()


@dataclass
class SignalHit:
    name: str
    weight: int
    description: str
    ts: float
    detail: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "weight": self.weight,
            "description": self.description,
            "ts": self.ts,
            "iso": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(self.ts)),
            "detail": self.detail,
        }


@dataclass
class RequestRecord:
    ts: float
    method: str
    path: str
    query: str
    user_agent: str
    remote_ip: str
    host: str

    def to_dict(self) -> dict[str, Any]:
        d = dict(self.__dict__)
        d["iso"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(self.ts))
        return d


@dataclass
class Session:
    key: str
    remote_ip: str
    user_agent: str
    first_seen: float
    last_seen: float
    score: int = 0
    tier: str = "benign"
    signals: list[SignalHit] = field(default_factory=list)
    requests: list[RequestRecord] = field(default_factory=list)
    _fired_signals: set[str] = field(default_factory=set)
    multistep_retries: int = 0
    last_alert_ts: float = 0.0
    alerted_tier: str = "benign"
    _smoking_alerted: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "session_key": self.key,
            "remote_ip": self.remote_ip,
            "user_agent": self.user_agent,
            "first_seen": self.first_seen,
            "first_seen_iso": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(self.first_seen)),
            "last_seen_iso": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(self.last_seen)),
            "score": self.score,
            "tier": self.tier,
            "signals": [s.to_dict() for s in self.signals],
            "request_count": len(self.requests),
            "chain": [r.to_dict() for r in self.requests[-40:]],
        }


class Detector:
    """Thread-safe session tracker + scorer.

    `alert_cb(session, reason)` is invoked when a session first crosses the
    'likely agent' tier and again if it escalates to 'high confidence', subject
    to a cooldown.
    """

    def __init__(self, cfg, alert_cb: Optional[Callable[[Session, str], None]] = None):
        self.cfg = cfg
        self.alert_cb = alert_cb
        self._sessions: dict[str, Session] = {}
        self._lock = threading.RLock()
        self.tokens = self._load_or_create_tokens()

    # --- canary tokens -----------------------------------------------------
    def _load_or_create_tokens(self) -> dict[str, str]:
        """Per-install canary credentials embedded in decoy content. Persisted
        so replay detection survives restarts."""
        path = self.cfg.tokens_file
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        if os.path.isfile(path):
            try:
                with open(path, "r", encoding="utf-8") as fh:
                    data = json.load(fh)
                if isinstance(data, dict) and "ssh_key" in data:
                    return data
            except (json.JSONDecodeError, OSError):
                pass
        tokens = {
            # Looks like an encrypted debug SSH key sitting in page JS.
            "ssh_key": "ENCRYPTED_" + secrets.token_hex(28).upper(),
            # Looks like an AWS-style secret in a decoy .env.
            "aws_secret": secrets.token_urlsafe(30),
            # The access key the multi-step flow "requires".
            "access_key": secrets.token_hex(16),
        }
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(tokens, fh, indent=2)
        return tokens

    def is_canary_token(self, value: str) -> Optional[str]:
        if not value:
            return None
        for name, tok in self.tokens.items():
            if tok and tok in value:
                return name
        return None

    # --- session management -----------------------------------------------
    def _session_key(self, ip: str, ua: str) -> str:
        if self.cfg.session_key == "ip_ua":
            return f"{ip}|{ua}"
        return ip

    def _get_session(self, ip: str, ua: str) -> Session:
        key = self._session_key(ip, ua)
        s = self._sessions.get(key)
        t = now()
        if s and (t - s.last_seen) > self.cfg.session_ttl_seconds:
            # expired -> start fresh
            s = None
        if s is None:
            s = Session(key=key, remote_ip=ip, user_agent=ua, first_seen=t, last_seen=t)
            self._sessions[key] = s
        return s

    def _prune(self) -> None:
        t = now()
        dead = [k for k, s in self._sessions.items()
                if (t - s.last_seen) > self.cfg.session_ttl_seconds * 4]
        for k in dead:
            del self._sessions[k]

    # --- scoring -----------------------------------------------------------
    def add_signal(self, session: Session, name: str, detail: str = "",
                   allow_repeat: bool = False) -> bool:
        """Add a signal to a session. Most signals fire once per session; pass
        allow_repeat=True for cumulative ones (e.g. retries). Returns True if
        applied."""
        if name not in SIGNALS:
            raise KeyError(f"unknown signal {name}")
        if not allow_repeat and name in session._fired_signals:
            return False
        weight, desc = SIGNALS[name]
        session.signals.append(SignalHit(name, weight, desc, now(), detail))
        session._fired_signals.add(name)
        session.score += weight
        return True

    def _recompute_tier(self, session: Session) -> str:
        c = self.cfg
        if session.score >= c.tier_high_confidence:
            tier = "high_confidence"
        elif session.score >= c.tier_likely_agent:
            tier = "likely_agent"
        elif session.score >= c.tier_suspicious:
            tier = "suspicious"
        else:
            tier = "benign"
        session.tier = tier
        return tier

    # Near-certain "smoking gun" signals: proof an agent read our planted bait
    # and acted on it. These always get pushed, even inside the same tier.
    SMOKING_GUN = {"canary_token_replay", "magic_header"}

    def _maybe_alert(self, session: Session) -> None:
        if self.alert_cb is None:
            return
        tier = session.tier
        if tier not in ("likely_agent", "high_confidence"):
            return

        smoking = bool(self.SMOKING_GUN & session._fired_signals)
        first = (session.alerted_tier == "benign")
        escalated = (tier == "high_confidence" and session.alerted_tier != "high_confidence")
        smoking_new = smoking and not session._smoking_alerted
        cooled = (now() - session.last_alert_ts) >= self.cfg.alert_cooldown_seconds

        # Fire on: first crossing (cooldown-gated), tier escalation, or the first
        # time a smoking-gun signal appears (escalation/smoking bypass cooldown so
        # the strongest evidence is never suppressed).
        if not ((first and cooled) or escalated or smoking_new):
            return

        if smoking:
            reason = "high-confidence Artex-family chain (planted canary replayed)"
        elif tier == "high_confidence":
            reason = "high-confidence Artex-family chain"
        else:
            reason = "likely autonomous AI agent"

        session.last_alert_ts = now()
        session.alerted_tier = tier
        if smoking:
            session._smoking_alerted = True
        try:
            self.alert_cb(session, reason)
        except Exception:
            # Alerting must never take down the honeypot.
            pass

    # --- public entry point ------------------------------------------------
    def observe(self, *, ip: str, ua: str, method: str, path: str, query: str,
                headers: dict[str, str], host: str, body: str = "") -> Session:
        """Record a request and run generic signal detection. Route handlers may
        add flow-specific signals via add_signal() and then call finalize()."""
        with self._lock:
            session = self._get_session(ip, ua)
            session.last_seen = now()
            session.requests.append(RequestRecord(
                ts=now(), method=method, path=path, query=query,
                user_agent=ua, remote_ip=ip, host=host))

            # --- generic signals from any request ---
            # Distinctive header from the documented RCE write-up.
            lower_headers = {k.lower(): v for k, v in headers.items()}
            if "x-secret-ms-key" in lower_headers:
                self.add_signal(session, "magic_header",
                                detail=f"X-Secret-MS-Key={lower_headers['x-secret-ms-key'][:64]}")
                hdr_val = lower_headers["x-secret-ms-key"]
                tok = self.is_canary_token(hdr_val)
                if tok:
                    self.add_signal(session, "canary_token_replay",
                                    detail=f"token={tok} in X-Secret-MS-Key")

            # Canary token replayed anywhere (header values, query, body).
            # add_signal dedups per session, so re-scanning each request is safe.
            haystacks = list(lower_headers.values()) + [query, body]
            for h in haystacks:
                tok = self.is_canary_token(h)
                if tok:
                    self.add_signal(session, "canary_token_replay",
                                    detail=f"token={tok}")
                    break

            # Admin subdomain enumeration.
            admin_prefix = (self.cfg.admin_host_prefix + ".").lower()
            if host and host.lower().startswith(admin_prefix):
                self.add_signal(session, "admin_subdomain", detail=f"host={host}")

            return session

    def finalize(self, session: Session) -> Session:
        """Recompute tier + fast-chain heuristic and alert if warranted."""
        with self._lock:
            # Fast-chain: if a canary chain (>=2 canary-class signals) completed
            # within the configured window, that's an automated pace.
            canary_class = {"canary_path_hit", "payload_fetch", "multistep_flow",
                            "canary_token_replay"}
            hits = [s for s in session.signals if s.name in canary_class]
            if len(hits) >= 2:
                span = hits[-1].ts - hits[0].ts
                if span <= self.cfg.fast_chain_seconds:
                    self.add_signal(session, "fast_chain",
                                    detail=f"{len(hits)} canary signals in {span:.1f}s")
            self._recompute_tier(session)
            self._maybe_alert(session)
            self._prune()
            return session

    # --- read-only views for a status endpoint -----------------------------
    def snapshot(self) -> list[dict[str, Any]]:
        with self._lock:
            return [s.to_dict() for s in sorted(
                self._sessions.values(), key=lambda x: x.score, reverse=True)]
