"""Alert sinks for ArtexPot.

Always writes a structured JSONL alert record. Optionally posts to a generic
JSON webhook or a Slack incoming webhook. Alerting failures are swallowed by the
caller so they can never take the honeypot down.
"""
from __future__ import annotations

import json
import logging
import os
import time
from typing import Any

try:
    import requests  # optional; only needed for webhook delivery
except ImportError:  # pragma: no cover
    requests = None  # type: ignore

log = logging.getLogger("artexpot.alert")


class Alerter:
    def __init__(self, cfg):
        self.cfg = cfg
        os.makedirs(os.path.dirname(cfg.alerts_log) or ".", exist_ok=True)

    def build_alert(self, session, reason: str) -> dict[str, Any]:
        return {
            "type": "artexpot_alert",
            "ts": time.time(),
            "iso": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "reason": reason,
            "tier": session.tier,
            "score": session.score,
            "remote_ip": session.remote_ip,
            "user_agent": session.user_agent,
            "first_seen_iso": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(session.first_seen)),
            "signals": [s.to_dict() for s in session.signals],
            "request_count": len(session.requests),
            "chain": [r.to_dict() for r in session.requests[-25:]],
        }

    def fire(self, session, reason: str) -> None:
        alert = self.build_alert(session, reason)

        # 1) structured log (always)
        with open(self.cfg.alerts_log, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(alert) + "\n")

        # 2) console (always) - concise one-liner for operators tailing logs
        sig_names = ", ".join(sorted({s.name for s in session.signals}))
        log.warning("ALERT [%s] score=%d ip=%s reason=%s signals=[%s]",
                    session.tier, session.score, session.remote_ip, reason, sig_names)

        # 3) webhook (optional)
        self._post_webhook(alert)

    def _post_webhook(self, alert: dict[str, Any]) -> None:
        url = self.cfg.webhook_url
        if not url:
            return
        if requests is None:
            log.error("webhook_url set but 'requests' is not installed; skipping")
            return
        try:
            if self.cfg.webhook_format == "slack":
                payload = {"text": self._slack_text(alert)}
            else:
                payload = alert
            requests.post(url, json=payload, timeout=self.cfg.webhook_timeout_seconds)
        except Exception as exc:  # pragma: no cover - network dependent
            log.error("webhook delivery failed: %s", exc)

    @staticmethod
    def _slack_text(alert: dict[str, Any]) -> str:
        lines = [
            f":rotating_light: *ArtexPot tripwire* — {alert['reason']}",
            f"*Tier:* {alert['tier']}  *Score:* {alert['score']}",
            f"*Source:* `{alert['remote_ip']}`  *UA:* `{alert['user_agent'][:120]}`",
            f"*Requests:* {alert['request_count']}  *First seen:* {alert['first_seen_iso']}",
            "*Signals:*",
        ]
        for s in alert["signals"]:
            lines.append(f"  • `{s['name']}` (+{s['weight']}) {s['description']}"
                         + (f" — {s['detail']}" if s.get('detail') else ""))
        return "\n".join(lines)
