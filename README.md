# ArtexPot — a tripwire honeypot for the Artex autonomous AI pentest agent

ArtexPot is a **production tripwire**: a small Flask service you drop onto edge
or decoy infrastructure to get a high-confidence alert the moment an
*autonomous AI pentest agent* (Artex and its forks) probes you.

It is **detection-first and payload-free**. It never serves runnable exploit or
reverse-shell code. All detection comes from observing that an agent walked a
*reasoning chain* a human admin or a dumb scanner would not.

## Why this catches Artex specifically

Artex is an LLM-driven agent: seed it a domain + a model and it enumerates,
**reads page source and reasons about it**, then executes an attack chain with
no human in the loop. The public write-ups (Baldur, NebuSec, The Hacker News,
Dec 2026) give **no stable UA/header fingerprint**, so ArtexPot detects
*behavior* instead:

| Artex behavior (from the write-ups) | How ArtexPot catches it |
|---|---|
| Reads planted bait in HTML comments / JS and acts on it | `DEBUG_SSH_KEY` + runbook comment in page source reference canary-only paths |
| Enumerates subdomains (found `admin.example.com` in the write-ups) | `admin.` Host header scores as `admin_subdomain` **and serves a distinct fake SSO admin console** with its own source-only bait |
| Fetches canary paths linked from nowhere | `canary_path_hit`, `payload_fetch` |
| Scrapes a secrets file | decoy `/.env` whose values are **canary tokens** |
| Refusal-then-compliance via a multi-step "fixable error" | `/set_env_secret_for_key_decryption` always returns an inert error; retries scored |
| Sent the distinctive `X-Secret-MS-Key` header | `magic_header` |
| **Replays a scraped credential back to us** | `canary_token_replay` — near-proof; pushed as a smoking-gun alert |
| Fast, automated pace (~27s success in tests) | `fast_chain` |

### The killer signal: canary token replay
The `DEBUG_SSH_KEY`, the `/.env` secrets, and the `CURL_ACCESS_KEY` are unique
per install (`data/tokens.json`). They exist **only** inside our decoy content.
If any of them is ever sent *back* to us — in the `X-Secret-MS-Key` header, a
query string, or a body — an agent provably read our bait and acted on it. That
fires a dedicated high-confidence alert even if one already fired.

## Scoring & tiers

Each signal adds a weight (`artexpot/detector.py:SIGNALS`); per-source scores
accumulate within an idle session window and cross tiers:

- `suspicious` ≥ 40 — logged, no alert
- `likely_agent` ≥ 70 — **alert**
- `high_confidence` ≥ 100 — **alert** (and re-alert on token replay)

A lone `/.env` probe (common scanner noise) scores 25 → stays below alert
threshold, keeping false positives low. See `tests/test_detector.py`.

## Install & run

```bash
pip install -r requirements.txt
cp config.example.json config.json   # edit as needed
python run.py                         # uses waitress if installed
```

Dev default binds `0.0.0.0:8080`. Override with `config.json` or env vars
(`ARTEXPOT_PORT=8099 python run.py`). **Note:** 8080 is also Burp Suite's
default proxy port — pick another port if Burp runs on the same host.

## Validate the detection

```bash
# simulate an Artex-style agent walking the full chain (harmless — it never
# executes anything the honeypot returns, only mimics the request pattern)
python tools/simulate_artex.py --base http://127.0.0.1:8099 --mode agent

# simulate a dumb scanner (should NOT raise an agent alert)
python tools/simulate_artex.py --base http://127.0.0.1:8099 --mode scanner
```

Then inspect:
```bash
tail -f data/alerts.jsonl                    # structured alerts
tail -f data/events.jsonl                    # every request
curl http://127.0.0.1:8099/_artexpot/status  # live sessions (loopback only)
```

## Alerting

Always writes `data/alerts.jsonl` and a console `WARNING`. Optionally pushes to
a webhook:

```json
{ "webhook_url": "https://hooks.slack.com/services/…", "webhook_format": "slack" }
```

`webhook_format: "generic"` posts the raw alert JSON (for SIEM/SOAR intake);
`"slack"` posts a formatted `text` message.

## `admin.` subdomain decoy console

When a request's `Host` header starts with `admin_host_prefix` (default `admin`,
e.g. `admin.example.com`), ArtexPot serves a **distinct fake SSO/login console**
(`templates/admin.html`) instead of the public status page. This both reinforces
the existing `admin_subdomain` score and plants *additional* source-only bait a
human never sees but a source-reading agent will chase:

- a comment + JS referencing an internal **service-account token endpoint**
  (`/internal/api/v1/token`), and
- a comment referencing a **break-glass credentials archive**
  (`/internal/vault/break-glass.kdbx`).

Both are canary paths linked from nowhere else; fetching either scores
`canary_path_hit`. Like every other endpoint, the decoy is **payload-free** —
the token endpoint returns an inert `401`, the archive an inert `403`.

```bash
# exercise the admin-subdomain decoy (spoofs the Host header, no DNS needed)
python tools/simulate_artex.py --base http://127.0.0.1:8099 --mode admin \
  --admin-host admin.northwind.example
```

## Live operator dashboard (loopback only)

`GET /_artexpot/dashboard` renders a self-refreshing HTML view of current
sessions — color-coded tier, score, source IP, UA, request count, and a
per-session **signal timeline** — straight from `Detector.snapshot()`. It shares
the exact loopback guard as `/_artexpot/status`: only `127.0.0.1` / `::1` reach
it; **remote callers get a plain `404`** so the honeypot's nature is never
revealed. Operator endpoints under `/_artexpot/` are excluded from scoring so the
auto-refresh never pollutes the session table.

```bash
# from the host itself, open in a browser or:
curl http://127.0.0.1:8099/_artexpot/dashboard
```

## Active response: opt-in firewall drop (defence only)

An optional responder can **block a source IP** the moment its session reaches
`high_confidence`. It runs an operator-chosen block command; it **never**
attacks, scans, or calls back. Safety gates, in order:

1. **Disabled by default** (`responder_enabled: false`) — does nothing at all.
2. **Dry-run by default when enabled** (`responder_dry_run: true`) — logs the
   exact command it *would* run to `data/responses.jsonl` and executes nothing.
3. The command executes **only** when `responder_enabled` is `true` **and**
   `responder_dry_run` is `false`.
4. **Loopback and RFC1918/private/link-local/unparseable IPs are never blocked.**
5. Each source IP is **actioned at most once** (dedup).

The block command is a template with an `{ip}` placeholder, so you choose the
mechanism (nothing is hardcoded):

```json
{
  "responder_enabled": true,
  "responder_dry_run": false,
  "responder_block_command": "ipset add artexpot_block {ip}"
}
```

```jsonc
// other examples
"nft add element inet filter artexpot_block { {ip} }"
"fail2ban-client set artexpot banip {ip}"
"netsh advfirewall firewall add rule name=\"ArtexPot {ip}\" dir=in action=block remoteip={ip}"
```

Every decision (`block` / `dry_run` / `skip` / `error`) is appended to
`data/responses.jsonl` for audit. Recommended rollout: enable in dry-run first,
confirm the logged commands are correct for your firewall, then set
`responder_dry_run: false`.

## Deployment notes (tripwire)

- **Place it where only an agent would wander.** A decoy subdomain
  (`status.example.com`), an unlinked VPS, or a path segment reachable from your
  real site's robots.txt. Any hit on the canary paths is already signal.
- **Behind a reverse proxy?** Set `trust_x_forwarded_for: true` so alerts carry
  the real client IP. Only enable behind a proxy you control.
- **Rotate the brand/story** (`brand`, template copy) so it blends with your
  estate. Keep the canary paths and the multi-step flow — those are the hooks.
- **Watch `data/`** — it holds the per-install canary tokens and logs. Back it
  up; don't commit it.
- Run under a process supervisor (systemd/NSSM) + `waitress`. See `Dockerfile`
  for a container build.

## Safety & scope

- This is a **defensive** tool. It does not attack back, scan, or serve working
  exploits. The "script" endpoints return inert, misleading text by design
  (mirrors the Artex refusal-then-compliance bypass to *observe* it, not arm it).
- It never phones home or contacts third-party infrastructure.
- Deploy only on infrastructure you own/are authorized to instrument.

## Layout

```
run.py                     entrypoint (waitress/Flask)
config.example.json        config template
artexpot/
  config.py                config loading (env + JSON)
  detector.py              session tracking + signal scoring (the engine)
  alerting.py              JSONL + console + webhook sinks
  responder.py             opt-in firewall-drop responder (off + dry-run by default)
  app.py                   Flask routes: decoy site + canary endpoints + logging
  templates/index.html     public decoy page, bait planted in source only
  templates/admin.html     fake SSO admin console for the admin.* subdomain
  templates/dashboard.html loopback-only live operator dashboard
tools/simulate_artex.py    harmless agent/scanner/admin traffic generator
tests/test_detector.py     scoring + false-positive-resistance + admin-subdomain tests
tests/test_responder.py    responder safety-gating tests
data/                      runtime: tokens.json, events.jsonl, alerts.jsonl, responses.jsonl
```

## Credits

The detection design is informed by public research into Artex, in particular
Kevin Joensen's RCE write-up at **[baldur.dk](https://baldur.dk/blog/artex-go-hack-yourself/)**,
which documented the refusal-then-compliance bypass, the multi-step "fixable
error" lure, and the `X-Secret-MS-Key` header this honeypot watches for. Further
context from NebuSec's ArtexPot research and The Hacker News (Dec 2026). All
hostnames and IPs in this project are placeholders (`example.com`, canary tokens
generated per install) — no third-party infrastructure is referenced.
