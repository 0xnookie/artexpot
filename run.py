#!/usr/bin/env python3
"""ArtexPot entrypoint.

Dev:         python run.py
Production:  uses waitress if installed (recommended), else Flask's server.

Config via config.json (see config.example.json) and/or ARTEXPOT_* env vars.
"""
from __future__ import annotations

import logging

from artexpot.app import create_app
from artexpot.config import Config


def main() -> None:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    cfg = Config.load()
    app = create_app(cfg)

    log = logging.getLogger("artexpot")
    log.info("ArtexPot listening on %s:%d (brand=%r)", cfg.host, cfg.port, cfg.brand)
    log.info("Canary tokens loaded from %s; events -> %s; alerts -> %s",
             cfg.tokens_file, cfg.events_log, cfg.alerts_log)

    try:
        from waitress import serve  # type: ignore
        log.info("Serving via waitress (production WSGI).")
        serve(app, host=cfg.host, port=cfg.port, threads=8, ident="")
    except ImportError:
        log.warning("waitress not installed; using Flask's built-in server "
                    "(fine for testing, not for production).")
        app.run(host=cfg.host, port=cfg.port, threaded=True)


if __name__ == "__main__":
    main()
