import asyncio
import base64
import hashlib
import re
from urllib.parse import parse_qs, urlencode, urlsplit

import pytest
from joserfc.jwk import RSAKey

from eudi_age_mcp.oauth import create_oauth_app
from eudi_age_mcp.remote import JWTVerifier

ORIGIN = "https://mcp.example"
VERIFIER = "a" * 43
CHALLENGE = (
    base64.urlsafe_b64encode(hashlib.sha256(VERIFIER.encode()).digest())
    .decode()
    .rstrip("=")
)


@pytest.fixture
def oauth(tmp_path):
    sent = []
    config = {
        "public_origin": ORIGIN,
        "signing_key": RSAKey.generate_key(2048).as_dict(private=True),
        "session_secret": "test-only-" + "s" * 43,
        "state_directory": str(tmp_path / "oauth"),
        "clients": [
            {
                "client_id": "agent-" + purpose,
                "redirect_uris": ["https://agent.example/" + purpose],
                "resource": ORIGIN + "/" + purpose + "/mcp",
                "scope": scope,
            }
            for purpose, scope in [
                ("age", "age:verify"),
                ("identity", "identity:verify"),
            ]
        ],
    }
    app = create_oauth_app(config, lambda email, code: sent.append((email, code)))
    app.config["TESTING"] = True
    return app, app.test_client(), sent, config


def params(purpose="age", **updates):
    return {
        "response_type": "code",
        "client_id": "agent-" + purpose,
        "redirect_uri": "https://agent.example/" + purpose,
        "scope": "age:verify" if purpose == "age" else "identity:verify",
        "resource": ORIGIN + "/" + purpose + "/mcp",
        "state": "caller-state",
        "code_challenge": CHALLENGE,
        "code_challenge_method": "S256",
    } | updates


def csrf(page):
    return re.search(rb'name="csrf" value="([^"]+)"', page.data)[1].decode()


def login(client, sent, query=None):
    query = query or params()
    url = "/oauth/authorize?" + urlencode(query)
    response = client.get(url, base_url=ORIGIN)
    assert response.status_code == 303, response.data
    page = client.get(response.location, base_url=ORIGIN)
    response = client.post(
        "/oauth/login",
        base_url=ORIGIN,
        data={"csrf": csrf(page), "action": "send", "email": "alice@example.org"},
    )
    assert response.status_code == 200, response.data
    assert len(sent) == 1
    response = client.post(
        "/oauth/login",
        base_url=ORIGIN,
        data={"csrf": csrf(response), "action": "verify", "code": sent[-1][1]},
    )
    assert response.status_code == 303, response.data
    page = client.get(response.location, base_url=ORIGIN)
    assert page.status_code == 200 and b"Autoriser" in page.data, page.data
    return url, page


def authorize(client, url, page, decision="allow"):
    response = client.post(
        url, base_url=ORIGIN, data={"csrf": csrf(page), "decision": decision}
    )
    assert response.status_code == 302, response.data
    return parse_qs(urlsplit(response.location).query)


def exchange(client, code, **changes):
    form = {
        "grant_type": "authorization_code",
        "code": code,
        "client_id": "agent-age",
        "redirect_uri": "https://agent.example/age",
        "code_verifier": VERIFIER,
        "resource": ORIGIN + "/age/mcp",
    } | changes
    return client.post("/oauth/token", base_url=ORIGIN, data=form)


def test_otp_consent_pkce_jwt_and_code_single_use(oauth):
    app, client, sent, _config = oauth
    metadata = client.get(
        "/.well-known/oauth-authorization-server/oauth", base_url=ORIGIN
    ).json
    assert metadata["issuer"] == ORIGIN + "/oauth"
    assert metadata["code_challenge_methods_supported"] == ["S256"]
    url, page = login(client, sent)
    code = authorize(client, url, page)
    assert code["state"] == ["caller-state"]
    assert code["iss"] == [ORIGIN + "/oauth"]
    response = exchange(client, code["code"][0])
    assert response.status_code == 200, response.data
    assert response.json["expires_in"] == 600 and response.json["refresh_token"]

    async def fetch():
        return client.get("/oauth/jwks.json", base_url=ORIGIN).json

    verifier = JWTVerifier(
        {
            "oauth_issuer": ORIGIN + "/oauth",
            "oauth_jwks_uri": ORIGIN + "/oauth/jwks.json",
            "resource": ORIGIN + "/age/mcp",
            "oauth_client_ids": ["agent-age"],
        },
        fetch,
    )
    valid = asyncio.run(verifier.verify_token(response.json["access_token"]))
    assert valid and valid.scopes == ["age:verify"] and valid.client_id == "agent-age"
    wrong = JWTVerifier(verifier.config | {"resource": ORIGIN + "/identity/mcp"}, fetch)
    assert asyncio.run(wrong.verify_token(response.json["access_token"])) is None
    assert exchange(client, code["code"][0]).status_code == 400
    # No raw email or bearer token stored in state.
    raw = app.extensions["oauth_store"].path.read_bytes()
    assert (
        b"alice@example.org" not in raw
        and response.json["access_token"].encode() not in raw
    )


@pytest.mark.parametrize(
    "change",
    [
        {"resource": "https://evil.example/mcp"},
        {"scope": "identity:verify"},
        {"code_challenge_method": "plain"},
        {"code_challenge": ""},
        {"state": ""},
        {"redirect_uri": "https://evil.example/callback"},
        {"client_id": "unregistered"},
    ],
)
def test_bad_authorization_never_redirects_or_sends_mail(oauth, change):
    _, client, sent, _ = oauth
    response = client.get(
        "/oauth/authorize?" + urlencode(params(**change)), base_url=ORIGIN
    )
    assert response.status_code == 400 and not response.location and not sent


def test_csrf_otp_attempts_and_browser_binding(oauth):
    _, client, sent, _ = oauth
    client.get("/oauth/authorize?" + urlencode(params()), base_url=ORIGIN)
    page = client.get("/oauth/login", base_url=ORIGIN)
    assert (
        client.post(
            "/oauth/login",
            base_url=ORIGIN,
            data={"action": "send", "email": "alice@example.org"},
        ).status_code
        == 403
    )
    form = {"csrf": csrf(page), "action": "send", "email": "alice@example.org"}
    page = client.post("/oauth/login", base_url=ORIGIN, data=form)
    actual = sent[-1][1]
    wrong = "000000" if actual != "000000" else "111111"
    for _ in range(5):
        assert (
            client.post(
                "/oauth/login",
                base_url=ORIGIN,
                data={"csrf": csrf(page), "action": "verify", "code": wrong},
            ).status_code
            == 400
        )
    assert (
        client.post(
            "/oauth/login",
            base_url=ORIGIN,
            data={"csrf": csrf(page), "action": "verify", "code": actual},
        ).status_code
        == 400
    )


def test_denial_and_wrong_pkce_resource_client(oauth):
    _, client, sent, _ = oauth
    url, page = login(client, sent)
    assert authorize(client, url, page, "deny")["error"] == ["access_denied"]
    for changes in (
        {"code_verifier": "b" * 43},
        {"resource": ORIGIN + "/identity/mcp"},
        {"redirect_uri": "https://agent.example/identity"},
        {"client_id": "agent-identity"},
    ):
        page = client.get(url, base_url=ORIGIN)
        code = authorize(client, url, page)["code"][0]
        assert exchange(client, code, **changes).status_code in {400, 401}
        assert exchange(client, code).status_code == 200


def test_expired_code_and_metadata_public_key_only(oauth, monkeypatch):
    import time

    _, client, sent, _ = oauth
    url, page = login(client, sent)
    code = authorize(client, url, page)["code"][0]
    now = time.time()
    monkeypatch.setattr(time, "time", lambda: now + 121)
    assert exchange(client, code).status_code == 400
    key = client.get("/oauth/jwks.json", base_url=ORIGIN).json["keys"][0]
    assert "d" not in key and key["alg"] == "RS256"
    assert (
        client.get("/oauth/jwks.json", base_url="https://evil.example").status_code
        == 403
    )


def test_rotating_refresh_replay_revokes_family(oauth):
    _, client, sent, _ = oauth
    url, page = login(client, sent)
    code = authorize(client, url, page)["code"][0]
    first = exchange(client, code).json

    def refresh(raw, **changes):
        return client.post(
            "/oauth/token",
            base_url=ORIGIN,
            data={
                "grant_type": "refresh_token",
                "refresh_token": raw,
                "client_id": "agent-age",
                "resource": ORIGIN + "/age/mcp",
            }
            | changes,
        )

    assert (
        refresh(first["refresh_token"], resource=ORIGIN + "/identity/mcp").status_code
        == 400
    )
    second = refresh(first["refresh_token"])
    assert second.status_code == 200, second.data
    assert second.json["refresh_token"] != first["refresh_token"]
    assert refresh(first["refresh_token"]).status_code == 400
    assert refresh(second.json["refresh_token"]).status_code == 400


def test_concurrent_code_exchange_and_disconnect(oauth):
    from concurrent.futures import ThreadPoolExecutor

    app, client, sent, _ = oauth
    url, page = login(client, sent)
    code = authorize(client, url, page)["code"][0]

    def redeem(_):
        return exchange(app.test_client(), code)

    with ThreadPoolExecutor(max_workers=2) as pool:
        responses = list(pool.map(redeem, range(2)))
    assert sorted(r.status_code for r in responses) == [200, 400]
    token = next(r.json for r in responses if r.status_code == 200)
    page = client.get("/oauth/account", base_url=ORIGIN)
    assert page.status_code == 200
    assert (
        client.post(
            "/oauth/disconnect", base_url=ORIGIN, data={"csrf": csrf(page)}
        ).status_code
        == 200
    )
    response = client.post(
        "/oauth/token",
        base_url=ORIGIN,
        data={
            "grant_type": "refresh_token",
            "refresh_token": token["refresh_token"],
            "client_id": "agent-age",
            "resource": ORIGIN + "/age/mcp",
        },
    )
    assert response.status_code == 400


def test_confidential_client_requires_its_secret(oauth):
    from werkzeug.security import generate_password_hash

    _, _, _, config = oauth
    config["clients"][0].update(
        token_endpoint_auth_method="client_secret_basic",
        client_secret_hash=generate_password_hash("test-only-secret"),
    )
    sent = []
    app = create_oauth_app(config, lambda email, code: sent.append((email, code)))
    app.config["TESTING"] = True
    client = app.test_client()
    url, page = login(client, sent)
    code = authorize(client, url, page)["code"][0]
    assert exchange(client, code).status_code in {400, 401}
    response = client.post(
        "/oauth/token",
        base_url=ORIGIN,
        auth=("agent-age", "test-only-secret"),
        data={
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": "https://agent.example/age",
            "code_verifier": VERIFIER,
            "resource": ORIGIN + "/age/mcp",
        },
    )
    assert response.status_code == 200, response.data


def test_email_failure_and_expiry_do_not_login(oauth, monkeypatch):
    import time

    _app, client, sent, _ = oauth
    client.get("/oauth/authorize?" + urlencode(params()), base_url=ORIGIN)
    page = client.get("/oauth/login", base_url=ORIGIN)
    page = client.post(
        "/oauth/login",
        base_url=ORIGIN,
        data={"csrf": csrf(page), "action": "send", "email": "alice@example.org"},
    )
    now = time.time()
    monkeypatch.setattr(time, "time", lambda: now + 601)
    assert (
        client.post(
            "/oauth/login",
            base_url=ORIGIN,
            data={"csrf": csrf(page), "action": "verify", "code": sent[-1][1]},
        ).status_code
        == 400
    )
    assert client.get("/oauth/account", base_url=ORIGIN).status_code == 401


def test_html_login_form_origin_and_csrf_remain_enforced(oauth):
    _, client, sent, _ = oauth
    client.get("/oauth/authorize?" + urlencode(params()), base_url=ORIGIN)
    page = client.get("/oauth/login", base_url=ORIGIN)
    # no-referrer makes browsers send Origin: null for HTML form POSTs.
    # same-origin preserves it on this form without leaking OAuth URLs externally.
    assert page.headers["Referrer-Policy"] == "same-origin"
    data = {"csrf": csrf(page), "action": "restart"}
    for origin in ("null", "https://foreign.example"):
        response = client.post(
            "/oauth/login", base_url=ORIGIN, headers={"Origin": origin}, data=data
        )
        assert response.status_code == 403
    response = client.post(
        "/oauth/login", base_url=ORIGIN, headers={"Origin": ORIGIN}, data=data
    )
    assert response.status_code == 303
    assert (
        client.post(
            "/oauth/login",
            base_url=ORIGIN,
            headers={"Origin": ORIGIN},
            data=data | {"csrf": "wrong"},
        ).status_code
        == 403
    )
    assert not sent


def test_consent_form_csp_allows_only_validated_client_return(oauth):
    _, client, sent, config = oauth
    config["clients"][1]["redirect_uris"] = ["https://identity-agent.example/callback"]
    _url, page = login(client, sent)
    policy = page.headers["Content-Security-Policy"]
    assert "form-action 'self' https://agent.example;" in policy
    assert "identity-agent.example" not in policy
    response = client.get(
        "/oauth/authorize?"
        + urlencode(params(redirect_uri="https://foreign.example/callback")),
        base_url=ORIGIN,
    )
    assert response.status_code == 400
    assert "form-action 'self';" in response.headers["Content-Security-Policy"]
    assert "foreign.example" not in response.headers["Content-Security-Policy"]
    query = params("identity", redirect_uri="https://identity-agent.example/callback")
    response = client.get("/oauth/authorize?" + urlencode(query), base_url=ORIGIN)
    assert response.status_code == 200
    assert (
        "form-action 'self' https://identity-agent.example;"
        in response.headers["Content-Security-Policy"]
    )
    # The login form still submits only to this service.
    page = client.get("/oauth/login", base_url=ORIGIN)
    assert "form-action 'self';" in page.headers["Content-Security-Policy"]
