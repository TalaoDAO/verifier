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


def test_real_hosted_stdio_worker_survives_processes(tmp_path):
    import asyncio
    from pathlib import Path
    from mcp import ClientSession, StdioServerParameters
    from mcp.client.stdio import stdio_client
    import anyio
    file=tmp_path/'client.json';file.write_text(json.dumps(WEB));file.chmod(0o600)
    owner=secrets.token_urlsafe(32)
    worker=Path(__file__).resolve().parents[1]/'web_worker.py'
    import sys
    async def call(name,args):
        with anyio.fail_after(10):
            async with stdio_client(StdioServerParameters(command=sys.executable,args=[str(worker),'--config',str(file),'--state-dir',str(tmp_path/'state')])) as (read,write):
                async with ClientSession(read,write) as client:
                    await client.initialize()
                    tools=(await client.list_tools()).tools
                    assert len(tools)==5
                    result=await client.call_tool(name,{'owner':owner,'arguments':args})
                    assert not result.is_error
                    return result.structured_content
    started=asyncio.run(call('start_age_verification',{}))
    polled=asyncio.run(call('get_verification_status',{'verification_id':started['verification_id']}))
    assert polled['status']=='pending' and 'age_over_18' not in polled
