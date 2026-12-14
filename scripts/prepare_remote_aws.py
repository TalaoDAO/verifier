"""Generate private Authlib/MCP deployment files offline, without overwriting existing state."""

import argparse
import json
import os
import re
import secrets
from pathlib import Path
from urllib.parse import urlsplit

from joserfc.jwk import RSAKey
from werkzeug.security import generate_password_hash

ROOT = Path(__file__).resolve().parents[1]
ORIGIN = "https://mcp.openid4vc-hub.com"


def generate(clients, output):
    if not isinstance(clients, dict) or set(clients) != {"age", "identity"}:
        raise ValueError("Provide age and identity OAuth client lists")
    seen, oauth_clients, credentials = set(), [], {}
    for purpose, entries in clients.items():
        if not isinstance(entries, list) or not entries:
            raise ValueError("Explicit clients required per purpose")
        for entry in entries:
            if (
                not isinstance(entry, dict)
                or not {"client_id", "redirect_uris"} <= set(entry)
                or set(entry)
                - {"client_id", "redirect_uris", "token_endpoint_auth_method"}
            ):
                raise ValueError(
                    "Only client ID, exact callbacks and optional authentication method accepted"
                )
            client = entry["client_id"]
            if (
                not isinstance(client, str)
                or not re.fullmatch(r"[a-z][a-z0-9-]{0,63}", client)
                or client in seen
            ):
                raise ValueError("Use unique dedicated client IDs across purposes")
            seen.add(client)
            uris = entry["redirect_uris"]
            if (
                not isinstance(uris, list)
                or not uris
                or any(not isinstance(uri, str) for uri in uris)
                or len(set(uris)) != len(uris)
            ):
                raise ValueError("Exact callbacks required")
            for uri in uris:
                u = urlsplit(uri)
                loopback = (
                    u.scheme == "http"
                    and u.hostname in {"localhost", "127.0.0.1"}
                    and u.port
                    and 1024 <= u.port <= 65535
                )
                if (
                    not u.hostname
                    or not (u.scheme == "https" or loopback)
                    or u.username
                    or u.password
                    or u.query
                    or u.fragment
                    or "*" in uri
                    or "REPLACE" in uri
                    or u.hostname.endswith(".invalid")
                    or any(c.isspace() for c in uri)
                ):
                    raise ValueError(
                        "Exact HTTPS or native loopback callbacks required, no placeholders"
                    )
            method = entry.get("token_endpoint_auth_method", "none")
            if method not in {"none", "client_secret_basic", "client_secret_post"}:
                raise ValueError("Unsupported token authentication")
            value = {
                "client_id": client,
                "redirect_uris": uris,
                "token_endpoint_auth_method": method,
                "scope": "age:verify" if purpose == "age" else "identity:verify",
                "resource": ORIGIN + "/" + purpose + "/mcp",
            }
            if method != "none":
                credentials[client] = secrets.token_urlsafe(48)
                value["client_secret_hash"] = generate_password_hash(
                    credentials[client]
                )
            oauth_clients.append(value)
    output = Path(output).resolve()
    if output.is_relative_to(ROOT):
        raise ValueError("Generate outside source checkout")
    if output.exists() and (not output.is_dir() or any(output.iterdir())):
        raise ValueError("Output must be new or empty")
    output.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(output, 0o700)

    def write(rel, data):
        target = output / rel
        target.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
        for directory in [target.parent, *target.parent.parents]:
            if directory == output.parent:
                break
            os.chmod(directory, 0o700)
        content = (
            json.dumps(data, indent=2) + "\n" if not isinstance(data, str) else data
        )
        with os.fdopen(
            os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w"
        ) as stream:
            stream.write(content)

    for purpose, port in [("age", 5090), ("identity", 5091)]:
        write(
            purpose + "/remote.json",
            {
                "public_origin": ORIGIN,
                "base_path": "/" + purpose,
                "oauth_issuer": ORIGIN + "/oauth",
                "oauth_jwks_uri": ORIGIN + "/oauth/jwks.json",
                "oauth_client_ids": [c["client_id"] for c in clients[purpose]],
                "bridge_config": "/opt/wallet-connectors-mcp/private/"
                + purpose
                + "/bridge-client.json",
                "state_directory": "/var/lib/wallet-connectors-mcp/" + purpose,
            },
        )
        write(purpose + "/service.env", "MCP_PORT=" + str(port) + "\n")
    write(
        "oauth/oauth.json",
        {
            "public_origin": ORIGIN,
            "clients": oauth_clients,
            "signing_key": RSAKey.generate_key(3072).as_dict(private=True),
            "session_secret": secrets.token_urlsafe(48),
            "state_directory": "/var/lib/wallet-connectors-mcp/oauth",
            "smtp": {
                "host": "REPLACE_WITH_SMTP_HOST",
                "port": 587,
                "username": "REPLACE_WITH_SMTP_USERNAME",
                "password": "REPLACE_WITH_SMTP_PASSWORD",
                "from_address": "REPLACE_WITH_VERIFIED_SENDER",
            },
        },
    )
    if credentials:
        write("agent-client-secrets.json", credentials)
    return output


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--clients", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    try:
        result = generate(json.loads(args.clients.read_text()), args.output)
    except (ValueError, OSError):
        raise SystemExit(
            "Not generated: check unique clients, exact callbacks, authentication methods and a new private output directory."
        ) from None
    print("Private files generated in", result)
    print(
        "Complete SMTP settings before installation. Preserve these keys; do not regenerate during updates."
    )
    print("No Bridge account, email, subscription or live configuration was created.")
