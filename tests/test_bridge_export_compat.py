"""Exercise the identity label exported by the real Bridge admin and registration UI."""

import json

import pytest
from test_identity import PID
from test_remote_prefix import prefixed

from eudi_age_mcp.config import ConfigurationError, load
from eudi_age_mcp.hosted import load_web
from eudi_age_mcp.remote import load_remote, scope_for
from eudi_age_mcp.server import tools_for


@pytest.mark.parametrize("label", ["identity", "pid"])
def test_native_bridge_identity_export_is_normalized_without_editing_file(
    tmp_path, label
):
    path = tmp_path / "native.json"
    data = PID | {"verification_purpose": label}
    path.write_text(json.dumps(data))
    path.chmod(0o600)
    original = path.read_bytes()
    result = load(path)
    assert result["verification_purpose"] == "pid"
    assert tools_for(result)[0].name == "start_identity_verification"
    assert path.read_bytes() == original
    path.write_text(json.dumps(data | {"scope": "openid age_verification"}))
    with pytest.raises(ConfigurationError):
        load(path)


@pytest.mark.parametrize("label", ["identity", "pid"])
def test_remote_bridge_export_selects_identity_tools_and_scope(tmp_path, label):
    cfg = prefixed(tmp_path, "pid")
    bridge = tmp_path / "bridge.json"
    bridge.write_text(json.dumps(cfg["bridge"] | {"verification_purpose": label}))
    bridge.chmod(0o600)
    original = bridge.read_bytes()
    remote = tmp_path / "remote.json"
    data = {k: v for k, v in cfg.items() if k not in {"bridge", "resource"}} | {
        "bridge_config": str(bridge)
    }
    remote.write_text(json.dumps(data))
    remote.chmod(0o600)
    loaded = load_remote(remote)
    assert loaded["bridge"]["verification_purpose"] == "pid"
    assert scope_for(loaded) == "identity:verify"
    assert tools_for(loaded["bridge"])[0].name == "start_identity_verification"
    assert bridge.read_bytes() == original
    bridge.write_text(
        json.dumps(
            cfg["bridge"]
            | {"verification_purpose": label, "scope": "openid age_verification"}
        )
    )
    with pytest.raises(ConfigurationError):
        load_web(bridge, callback_path="/identity/callback")
