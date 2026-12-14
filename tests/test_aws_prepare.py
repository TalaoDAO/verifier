import pytest

from eudi_age_mcp.oauth import create_oauth_app
from oauth_server import load_private, smtp_sender
from scripts.prepare_remote_aws import generate


def clients():
    return {
        p: [
            {"client_id": "agent-" + p, "redirect_uris": ["https://agent.example/" + p]}
        ]
        for p in ("age", "identity")
    }


def test_private_generator_loadable_and_never_overwrites(tmp_path):
    config = clients()
    config["age"][0]["token_endpoint_auth_method"] = "client_secret_post"
    out = generate(config, tmp_path / "generated")
    for path in [out, *out.rglob("*")]:
        assert path.stat().st_mode & 0o777 == (0o700 if path.is_dir() else 0o600)
    for purpose in ("age", "identity"):
        remote = load_private(out / purpose / "remote.json")
        assert remote["oauth_issuer"] == "https://mcp.openid4vc-hub.com/oauth"
        assert remote["base_path"] == "/" + purpose
    oauth = load_private(out / "oauth/oauth.json")
    assert "d" in oauth["signing_key"]
    assert "client_secret_hash" in oauth["clients"][0]
    assert load_private(out / "agent-client-secrets.json")["agent-age"]
    oauth["state_directory"] = str(tmp_path / "state")
    app = create_oauth_app(
        oauth, lambda *args: pytest.fail("Generator must not send email")
    )
    metadata = app.test_client().get(
        "/.well-known/oauth-authorization-server/oauth", base_url=oauth["public_origin"]
    )
    assert metadata.status_code == 200
    with pytest.raises(ValueError):
        smtp_sender(oauth["smtp"])
    before = (out / "oauth/oauth.json").read_bytes()
    with pytest.raises(ValueError):
        generate(config, out)
    assert (out / "oauth/oauth.json").read_bytes() == before


@pytest.mark.parametrize(
    "bad",
    [
        {"client_id": "agent-identity"},
        {"redirect_uris": ["https://REPLACE.invalid/cb"]},
        {"redirect_uris": ["https://agent.example/*"]},
        {"redirect_uris": ["http://public.example/cb"]},
        {"token_endpoint_auth_method": "password"},
    ],
)
def test_invalid_client_creates_no_files(tmp_path, bad):
    config = clients()
    config["age"][0].update(bad)
    output = tmp_path / "output"
    with pytest.raises(ValueError):
        generate(config, output)
    assert not output.exists()
