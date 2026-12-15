import json
import secrets
import time

import pytest

from eudi_age_mcp.config import ConfigurationError
from eudi_age_mcp.hosted import HostedStore, load_web
from eudi_age_mcp.oidc import ServiceError

WEB = {'issuer':'https://login.example','client_id':'web-age','client_secret':'fixture-only',
    'redirect_uris':['https://demo.example/mcp-demo/callback'],'token_endpoint_auth_method':'client_secret_basic',
    'scope':'openid age_verification','verification_purpose':'age_verification','response_type':'code','code_challenge_method':'S256'}


class FakeOIDC:
    def __init__(self, config): pass
    def authorize(self,row): return 'https://login.example/authorize?state='+row['oauth_state']
    def complete(self,row,code):
        if code != 'fixture-code': raise ServiceError()
        return time.time()+60


def test_web_config_and_native_client_separation(tmp_path):
    file = tmp_path/'web.json'; file.write_text(json.dumps(WEB)); file.chmod(0o600)
    config = load_web(file)
    assert config['web_origin'] == 'https://demo.example'
    for change in [{'scope':'openid profile'}, {'redirect_uris':['http://127.0.0.1:5088/callback']},
                   {'client_secret':''}, {'verification_purpose':'identity'}]:
        file.write_text(json.dumps(WEB | change))
        with pytest.raises(ConfigurationError): load_web(file)


def test_persistent_mcp_state_owner_isolation_replay_and_encryption(tmp_path):
    config = WEB | {'web_origin':'https://demo.example'}
    state_dir = tmp_path/'state'
    owner, stranger = secrets.token_urlsafe(32),secrets.token_urlsafe(32)
    store = HostedStore(config,state_dir,FakeOIDC)
    result = store.run(owner,'start_age_verification',{})
    assert result['verification_url'].startswith('https://demo.example/mcp-demo/v/')
    identifier = result['verification_id']
    view = result['verification_url'].rsplit('/',1)[1]
    with pytest.raises(ServiceError): store.run(stranger,'get_verification_status',{'verification_id':identifier})
    auth = store.run(owner,'authorize_browser',{'view':view})
    oauth_state = auth['authorization_url'].split('state=')[1]
    reopened = HostedStore(config,state_dir,FakeOIDC)
    with pytest.raises(ServiceError): reopened.run(stranger,'complete_browser',{'state':oauth_state,'code':'fixture-code'})
    reopened.run(owner,'complete_browser',{'state':oauth_state,'code':'fixture-code'})
    assert reopened.run(owner,'get_verification_status',{'verification_id':identifier})['age_over_18'] is True
    with pytest.raises(ServiceError): reopened.run(owner,'complete_browser',{'state':oauth_state,'code':'fixture-code'})
    assert identifier.encode() not in store.database.read_bytes()
    assert oauth_state.encode() not in store.database.read_bytes()
    assert store.database.stat().st_mode & 0o077 == 0
    reopened.run(owner,'reset_browser',{})
    with pytest.raises(ServiceError): reopened.run(owner,'get_verification_status',{'verification_id':identifier})
