"""Loopback-only OAuth launcher; TLS and Host fixed by the local Nginx proxy."""

import argparse
import json
import logging
import smtplib
import ssl
import stat
from email.message import EmailMessage
from pathlib import Path

import uvicorn
from starlette.middleware.wsgi import WSGIMiddleware

from eudi_age_mcp.oauth import create_oauth_app


def load_private(path):
    path = Path(path)
    if (
        path.is_symlink()
        or not stat.S_ISREG(path.stat().st_mode)
        or path.stat().st_mode & 0o077
    ):
        raise ValueError("Private configuration must be a regular 0600 file")
    return json.loads(path.read_text())


def smtp_sender(config):
    if config.get("port") not in {465, 587}:
        raise ValueError("SMTP TLS port 465 or 587 required")
    if any(
        not isinstance(config.get(field), str)
        or not config[field]
        or "REPLACE" in config[field]
        or "\n" in config[field]
        or "\r" in config[field]
        for field in ("host", "username", "password", "from_address")
    ):
        raise ValueError("Complete the actual SMTP settings")

    def send(email, code):
        message = EmailMessage()
        message["From"] = config["from_address"]
        message["To"] = email
        message["Subject"] = "Votre code de connexion Wallet Connectors"
        message.set_content(
            "Votre code de connexion MCP : "
            + code
            + "\n\nValable dix minutes, cinq essais maximum. Ce code ne prouve ni votre âge ni votre identité. Si vous ne l’avez pas demandé, ignorez cet email."
        )
        context = ssl.create_default_context()
        factory = smtplib.SMTP_SSL if config["port"] == 465 else smtplib.SMTP
        kwargs = {"context": context} if config["port"] == 465 else {}
        with factory(config["host"], config["port"], timeout=10, **kwargs) as smtp:
            if config["port"] == 587:
                smtp.ehlo()
                smtp.starttls(context=context)
                smtp.ehlo()
            smtp.login(config["username"], config["password"])
            smtp.send_message(message)

    return send


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", required=True)
    parser.add_argument("--port", type=int, default=5092)
    args = parser.parse_args()
    try:
        config = load_private(args.config)
        app = create_oauth_app(config, smtp_sender(config["smtp"]))
    except Exception:  # noqa: BLE001 — sanitize private configuration failures.
        raise SystemExit(
            "OAuth unavailable: check private configuration, RSA key and state permissions."
        ) from None
    logging.disable(logging.CRITICAL)
    uvicorn.run(
        WSGIMiddleware(app),
        host="127.0.0.1",
        port=args.port,
        access_log=False,
        log_config=None,
        proxy_headers=False,
    )
