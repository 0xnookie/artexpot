"""ArtexPot - a canary-based tripwire honeypot for the Artex autonomous AI pentest agent.

Detection-first, payload-free: we never serve runnable exploit/reverse-shell code.
Value comes from catching the *reasoning chain* an autonomous LLM agent walks
(reads planted bait in page source -> fetches a comment-only canary path ->
walks a multi-step "fixable error" flow -> replays a planted canary token),
which a human admin or a dumb scanner will not do.
"""

__version__ = "1.0.0"
