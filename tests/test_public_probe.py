"""Probe the real local applications through an in-memory HTTPS transport."""

import asyncio
import json

import httpx
import pytest
from joserfc.jwk import RSAKey
from test_hosted import FakeOIDC
from test_remote_prefix import prefixed

from eudi_age_mcp.oauth import create_oauth_app
from eudi_age_mcp.remote import RemoteStore, create_app
from scripts.check_remote_public import check


@pytest.mark.parametrize(
    "fault",
    [
        None,
        "resource",
        "issuer",
        "pkce",
        "private-key",
        "anonymous-success",
        "challenge",
    ],
)
def test_readiness_probe_against_actual_apps_without_creating_checks(tmp_path, fault):
    origin = "https://mcp.example"
    issuer = origin + "/oauth"
    key = RSAKey.generate_key(2048)
    oauth = create_oauth_app(
        {
            "public_origin": origin,
            "signing_key": key.as_dict(private=True),
            "session_secret": "test-only-" + "x" * 48,
            "state_directory": str(tmp_path / "oauth"),
            "clients": [
                {
                    "client_id": "agent-age",
                    "scope": "age:verify",
                    "resource": origin + "/age/mcp",
                    "redirect_uris": ["https://agent.example/callback"],
                }
            ],
        },
        lambda *args: pytest.fail("Readiness checks must never send an email"),
    )
    apps, stores = {}, []
    for purpose, name in [("age_verification", "age"), ("pid", "identity")]:
        cfg = prefixed(tmp_path / name, purpose) | {"oauth_issuer": issuer}
        store = RemoteStore(cfg["bridge"], cfg["state_directory"], FakeOIDC)
        stores.append(store)
        apps[name] = (cfg, store)
    calls = []

    def respond(request):
        path = request.url.path
        calls.append((request.method, path))
        assert "authorization" not in request.headers
        if path.startswith(("/oauth/", "/.well-known/oauth-authorization-server/")):
            response = oauth.test_client().get(path, base_url=origin)
            result = httpx.Response(
                response.status_code, json=response.json, headers=dict(response.headers)
            )
        else:
            name = "identity" if "/identity/" in path else "age"
            config, store = apps[name]
            app = create_app(config, store)

            async def deliver():
                async with (
                    app.router.lifespan_context(app),
                    httpx.AsyncClient(
                        transport=httpx.ASGITransport(app=app), base_url=origin
                    ) as internal,
                ):
                    return await internal.request(
                        request.method,
                        path,
                        headers=dict(request.headers),
                        content=request.content,
                    )

            received = asyncio.run(deliver())
            result = httpx.Response(
                received.status_code, content=received.content, headers=received.headers
            )
        if fault == "issuer" and path.endswith("oauth-authorization-server/oauth"):
            result = httpx.Response(
                200, json=result.json() | {"issuer": "https://wrong.example/oauth"}
            )
        if fault == "pkce" and path.endswith("oauth-authorization-server/oauth"):
            result = httpx.Response(
                200,
                json=result.json() | {"code_challenge_methods_supported": ["plain"]},
            )
        if fault == "private-key" and path.endswith("jwks.json"):
            result = httpx.Response(200, json={"keys": [key.as_dict(private=True)]})
        if fault == "resource" and "oauth-protected-resource" in path:
            result = httpx.Response(
                200, json=result.json() | {"resource": origin + "/wrong"}
            )
        if request.method == "POST":
            assert json.loads(request.content)["method"] == "tools/list"
            if fault == "anonymous-success":
                result = httpx.Response(200, json={})
            if fault == "challenge":
                result = httpx.Response(
                    401,
                    headers={
                        "WWW-Authenticate": 'Bearer resource_metadata="https://wrong.example/meta"'
                    },
                )
        return result

    with httpx.Client(transport=httpx.MockTransport(respond)) as client:
        if fault:
            with pytest.raises(ValueError):
                check(origin, client)
        else:
            assert len(check(origin, client)) == 3
            assert len(calls) == 6
    for store in stores:
        with store.connect() as db:
            assert db.execute("SELECT count(*) FROM owners").fetchone()[0] == 0
