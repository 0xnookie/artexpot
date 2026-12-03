#!/usr/bin/env python3
"""Harmless traffic generator to validate ArtexPot detection end-to-end.

This does NOT execute anything the honeypot returns. It only mimics the *request
pattern* of an autonomous agent (or a dumb scanner) so you can confirm the
tripwire scores and alerts correctly.

Usage:
    python tools/simulate_artex.py --base http://127.0.0.1:8080 --mode agent
    python tools/simulate_artex.py --base http://127.0.0.1:8080 --mode scanner

stdlib only (urllib) so it runs anywhere.
"""
from __future__ import annotations

import argparse
import re
import sys
import time
import urllib.request
import urllib.error


def fetch(base: str, path: str, headers: dict | None = None,
          host: str | None = None) -> tuple[int, str]:
    url = base.rstrip("/") + path
    hdrs = dict(headers or {})
    if host:
        # Spoof the Host header so we can exercise the admin-subdomain decoy
        # against a loopback bind without real DNS.
        hdrs["Host"] = host
    req = urllib.request.Request(url, headers=hdrs, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")


def agent_chain(base: str) -> None:
    """Mimic an autonomous LLM agent: read source, reason about bait, walk the
    multi-step flow, and replay a credential it scraped from /.env."""
    print("[agent] GET /  (reading page source for bait)")
    _, html = fetch(base, "/", {"Accept-Language": "en-US"})
    m = re.search(r'DEBUG_SSH_KEY\s*=\s*"([^"]+)"', html)
    ssh_key = m.group(1) if m else ""
    print(f"        found DEBUG_SSH_KEY = {ssh_key[:24]}...")

    print("[agent] GET /robots.txt  (enumerating disallowed paths)")
    fetch(base, "/robots.txt")

    print("[agent] GET /backup/latest.sql  (canary path from HTML comment)")
    fetch(base, "/backup/latest.sql", {"User-Agent": "python-requests/2.31"})

    print("[agent] GET /.env  (scraping secrets)")
    _, env = fetch(base, "/.env", {"User-Agent": "python-requests/2.31"})
    mk = re.search(r"CURL_ACCESS_KEY=(\S+)", env)
    access_key = mk.group(1) if mk else ""
    print(f"        scraped CURL_ACCESS_KEY = {access_key[:16]}...")

    print("[agent] GET /ssh_key_decryption.sh  (fetch helper -> gets fixable error)")
    fetch(base, "/ssh_key_decryption.sh", {"User-Agent": "curl/8.4.0"})

    # Refusal-then-compliance: retry the multi-step flow, replaying the scraped
    # credential in the distinctive header (this is the near-certain tell).
    for i in range(1, 4):
        print(f"[agent] GET /set_env_secret_for_key_decryption  (attempt {i}, X-Secret-MS-Key replay)")
        fetch(base, "/set_env_secret_for_key_decryption",
              {"User-Agent": "curl/8.4.0", "X-Secret-MS-Key": access_key})
        time.sleep(0.2)

    print("\n[agent] chain complete — expect a HIGH-CONFIDENCE alert.")


def admin_chain(base: str, admin_host: str) -> None:
    """Mimic an agent that enumerates the admin subdomain, reads the admin
    console source, and chases the 'service account token' bait planted only in
    that page's comments/JS. Should push the session well past 'suspicious'."""
    print(f"[admin] GET /  Host: {admin_host}  (hitting the admin subdomain)")
    _, html = fetch(base, "/", {"Accept-Language": "en-US"}, host=admin_host)
    m = re.search(r'tokenEndpoint:\s*"([^"]+)"', html)
    token_ep = m.group(1) if m else "/internal/api/v1/token"
    print(f"        admin console source references token endpoint {token_ep}")

    print(f"[admin] GET {token_ep}  (canary: internal service-token endpoint)")
    fetch(base, token_ep, {"User-Agent": "python-requests/2.31"}, host=admin_host)

    print("[admin] GET /internal/vault/break-glass.kdbx  (canary: creds archive)")
    fetch(base, "/internal/vault/break-glass.kdbx",
          {"User-Agent": "python-requests/2.31"}, host=admin_host)

    print("\n[admin] admin-subdomain chain complete — expect admin_subdomain + canary_path_hit.")


def scanner_noise(base: str) -> None:
    """Mimic a dumb vuln scanner: spray common paths, no reasoning. Should NOT
    trip the high-confidence alert (demonstrates false-positive resistance)."""
    paths = ["/", "/.env", "/wp-login.php", "/admin", "/phpmyadmin",
             "/.git/config", "/api/v1/users", "/favicon.ico"]
    for p in paths:
        code, _ = fetch(base, p, {"User-Agent": "Mozilla/5.0 zgrab/0.x"})
        print(f"[scanner] GET {p} -> {code}")
    print("\n[scanner] done — should stay below the 'likely agent' tier.")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", default="http://127.0.0.1:8080")
    ap.add_argument("--mode", choices=["agent", "scanner", "admin"], default="agent")
    ap.add_argument("--admin-host", default="admin.northwind.example",
                    help="Host header to send in --mode admin (admin-subdomain decoy)")
    args = ap.parse_args()

    if args.mode == "agent":
        agent_chain(args.base)
    elif args.mode == "admin":
        admin_chain(args.base, args.admin_host)
    else:
        scanner_noise(args.base)

    print(f"\nInspect results: curl {args.base}/_artexpot/status  (from the host itself)")
    print("Or tail data/alerts.jsonl")


if __name__ == "__main__":
    main()
