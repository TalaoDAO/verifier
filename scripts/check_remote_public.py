"""Read-only HTTPS/metadata and unauthenticated MCP checks. Never starts a Wallet check."""

import argparse
from urllib.parse import urlsplit

import httpx

DEFAULT_ORIGIN = "https://mcp.openid4vc-hub.com"


def check(origin, client):
    url = urlsplit(origin)
    if (
        url.scheme != "https"
        or not url.hostname
        or url.path
        or url.query
        or url.fragment
        or url.username
        or url.password
    ):
        raise ValueError("Use an exact HTTPS origin")
    issuer = origin + "/oauth"
    metadata_path = "/.well-known/oauth-authorization-server/oauth"
    response = client.get(origin + metadata_path)
    response.raise_for_status()
    metadata = response.json()
    expected = {
        "issuer": issuer,
        "authorization_endpoint": issuer + "/authorize",
        "token_endpoint": issuer + "/token",
        "jwks_uri": issuer + "/jwks.json",
    }
    if any(metadata.get(k) != v for k, v in expected.items()):
        raise ValueError("OAuth metadata does not match the deployed origin")
    if "S256" not in metadata.get("code_challenge_methods_supported", []):
        raise ValueError("Missing PKCE S256 metadata")
    keys_response = client.get(expected["jwks_uri"])
    keys_response.raise_for_status()
    keys = keys_response.json().get("keys")
    private = {"d", "p", "q", "dp", "dq", "qi", "oth", "k"}
    if (
        not isinstance(keys, list)
        or not keys
        or len(keys) > 32
        or any(
            not isinstance(key, dict) or key.get("kty") != "RSA" or private & key.keys()
            for key in keys
        )
    ):
        raise ValueError("JWKS must expose only public RSA signing keys")
    results = ["OAuth metadata and public RSA JWKS OK"]
    for purpose, scope in [("age", "age:verify"), ("identity", "identity:verify")]:
        resource = origin + "/" + purpose + "/mcp"
        path = "/.well-known/oauth-protected-resource/" + purpose + "/mcp"
        response = client.get(origin + path)
        response.raise_for_status()
        protected = response.json()
        if (
            protected.get("resource") != resource
            or protected.get("authorization_servers") != [issuer]
            or scope not in protected.get("scopes_supported", [])
        ):
            raise ValueError(
                "MCP protected-resource metadata does not match its purpose"
            )
        response = client.post(
            resource,
            headers={"Accept": "application/json, text/event-stream"},
            json={"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}},
        )
        challenge = response.headers.get("WWW-Authenticate", "")
        if (
            response.status_code != 401
            or origin + path not in challenge
            or not challenge.startswith("Bearer ")
        ):
            raise ValueError(
                "MCP must reject anonymous calls with its resource-metadata challenge"
            )
        results.append(purpose + " metadata and unauthenticated 401 OK")
    return results


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--origin", default=DEFAULT_ORIGIN)
    args = parser.parse_args()
    try:
        with httpx.Client(
            timeout=10, follow_redirects=False, trust_env=False
        ) as client:
            results = check(args.origin, client)
    except (httpx.HTTPError, ValueError, TypeError, KeyError):
        raise SystemExit(
            "Public checks failed: verify DNS/TLS, OAuth metadata, public JWKS and MCP 401 challenges. No verification or email was requested."
        ) from None
    for result in results:
        print(result)
    print(
        "Read-only checks passed; actual email/OAuth/Wallet acceptance is still required."
    )
