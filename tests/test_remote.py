import asyncio
import json
import time
from urllib.parse import urlsplit, parse_qs

import httpx
import anyio
import pytest
from joserfc import jwt
from joserfc.jwk import RSAKey
from mcp.server.auth.provider import AccessToken

from eudi_age_mcp.remote import JWTVerifier, RemoteStore, browser_app, create_app, load_remote
from eudi_age_mcp.oidc import ServiceError
from eudi_age_mcp.config import ConfigurationError
from test_hosted import WEB, FakeOIDC


def settings(tmp_path):
    origin = 'https://mcp.example'
    return {'public_origin':origin, 'resource':origin+'/mcp',
        'oauth_issuer':'https://auth.example/realms/agents', 'oauth_jwks_uri':'https://auth.example/keys',
        'oauth_client_ids':['chatgpt-age'], 'state_directory':str(tmp_path/'state'),
        'bridge': WEB | {'redirect_uri':origin+'/callback', 'web_origin':origin,
            'redirect_uris':[origin+'/callback']}}


def access(subject='alice', client='chatgpt-age'):
    return AccessToken(token='test-only', client_id=client, subject=subject,
                       scopes=['age:verify'], resource='https://mcp.example/mcp')


def test_remote_owner_isolation_restart_and_cookie_bound_callback(tmp_path):
    config = settings(tmp_path)
    store = RemoteStore(config['bridge'], config['state_directory'], FakeOIDC)
    alice, bob = store.owner(access()), store.owner(access('bob'))
    assert alice != bob and alice != store.owner(access(client='other'))
    started = store.operate(alice, lambda s:s.start())
    handle = started['verification_id']
    with pytest.raises(ServiceError):
        store.operate(bob, lambda s:s.status(handle))
    browser = browser_app(store).test_client()
    link = urlsplit(started['verification_url']).path
    page = browser.get(link, base_url=config['public_origin'])
    assert page.status_code == 200 and b'age_over_18' not in page.data
    cookie = browser.get_cookie('__Host-eudi-age-browser', domain='mcp.example')
    assert cookie.secure and cookie.http_only
    assert browser.post(link+'/start', base_url=config['public_origin'], data={'browser':'wrong'}).status_code == 403
    auth = browser.post(link+'/start', base_url=config['public_origin'], data={'browser':cookie.value})
    assert auth.status_code == 303
    state = parse_qs(urlsplit(auth.location).query)['state'][0]
    callback = '/callback?state='+state+'&code=fixture-code&iss=https://login.example'
    assert browser_app(store).test_client().get(callback, base_url=config['public_origin']).status_code == 400
    done = browser.get(callback, base_url=config['public_origin'])
    assert done.status_code == 303 and 'code=' not in done.location
    assert browser.get(callback, base_url=config['public_origin']).status_code == 400
    reopened = RemoteStore(config['bridge'], config['state_directory'], FakeOIDC)
    assert reopened.owner(access()) == alice
    assert reopened.operate(alice, lambda s:s.status(handle))['age_over_18'] is True
    assert handle.encode() not in store.database.read_bytes()
    assert state.encode() not in store.database.read_bytes()
    assert browser.get(link, base_url='https://evil.example').status_code == 403
    assert browser.get(link+'/status', base_url=config['public_origin']).json['status'] == 'verified'
    with pytest.raises(ServiceError): store.open_ticket('forged')


def test_remote_verifier_signature_audience_dates_scope_client_and_subject(tmp_path):
    config = settings(tmp_path)
    key, other = RSAKey.generate_key(2048), RSAKey.generate_key(2048)
    async def fetch(): return {'keys':[key.as_dict(private=False)]}
    verifier = JWTVerifier(config, fetch)
    now = int(time.time())
    claims = {'iss':config['oauth_issuer'], 'aud':config['resource'], 'sub':'alice',
              'iat':now, 'exp':now+300, 'azp':'chatgpt-age', 'scope':'age:verify'}
    def token(change=None, signing=key):
        return jwt.encode({'alg':'RS256', 'typ':'at+jwt'}, claims | (change or {}), signing)
    async def scenario():
        valid = await verifier.verify_token(token())
        assert valid.subject == 'alice' and valid.resource == config['resource']
        for change in ({'iss':'https://evil.example'}, {'aud':'another-service'}, {'exp':now-1},
                       {'iat':now+600}, {'scope':'openid'}, {'sub':''}, {'sub':42},
                       {'azp':'another-client'}, {'exp':True}, {'client_id':'different-client'}):
            assert await verifier.verify_token(token(change)) is None
        assert await verifier.verify_token(token(signing=other)) is None
        assert await verifier.verify_token('invalid') is None
    asyncio.run(scenario())


def test_real_mcp_http_auth_tools_and_cross_caller_denial(tmp_path):
    config = settings(tmp_path)
    store = RemoteStore(config['bridge'], config['state_directory'], FakeOIDC)
    class Verifier:
        async def verify_token(self, token):
            return access(token) if token in {'alice','bob'} else None
    app = create_app(config, store, Verifier())
    async def scenario():
        async with app.router.lifespan_context(app):
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=config['public_origin']) as client:
                headers = {'Accept':'application/json, text/event-stream', 'Authorization':'Bearer alice'}
                def rpc(method, params): return {'jsonrpc':'2.0','id':1,'method':method,'params':params}
                body = rpc('tools/list', {})
                assert (await client.post('/mcp', json=body)).status_code == 401
                metadata = await client.get('/.well-known/oauth-protected-resource/mcp')
                assert metadata.status_code == 200
                assert metadata.json()['resource'] == config['resource']
                tools = await client.post('/mcp', headers=headers, json=body)
                assert tools.status_code == 200, tools.text
                assert [t['name'] for t in tools.json()['result']['tools']] == ['start_age_verification','get_verification_status']
                start = await client.post('/mcp', headers=headers, json=rpc('tools/call', {'name':'start_age_verification','arguments':{}}))
                result = start.json()['result']['structuredContent']
                assert result['verification_url'].startswith(config['public_origin']+'/v/')
                handle = result['verification_id']
                status = rpc('tools/call', {'name':'get_verification_status', 'arguments':{'verification_id':handle}})
                stranger = await client.post('/mcp', headers=headers | {'Authorization':'Bearer bob'}, json=status)
                assert stranger.json()['result']['isError'] is True
                own = await client.post('/mcp', headers=headers, json=status)
                assert own.json()['result']['structuredContent']['status'] == 'pending'
                bad = await client.post('/mcp', headers=headers, json=rpc('tools/call', {'name':'start_age_verification','arguments':{'owner':store.owner(access('bob'))}}))
                assert bad.json()['result']['isError'] is True
    async def bounded():
        with anyio.fail_after(15):
            await scenario()
    asyncio.run(bounded())


def test_remote_configuration_keeps_native_and_demo_clients_separate(tmp_path):
    cfg = settings(tmp_path)
    bridge = tmp_path/'bridge.json'
    bridge.write_text(json.dumps(cfg['bridge'])); bridge.chmod(0o600)
    remote = tmp_path/'remote.json'
    data = {k:v for k,v in cfg.items() if k not in {'bridge','resource'}} | {'bridge_config':str(bridge)}
    remote.write_text(json.dumps(data));remote.chmod(0o600)
    assert load_remote(remote)['bridge']['redirect_uri'] == cfg['public_origin']+'/callback'
    for change in ({'public_origin':'http://mcp.example'}, {'oauth_client_ids':[]},
                   {'oauth_issuer':cfg['bridge']['issuer']}):
        remote.write_text(json.dumps(data | change))
        with pytest.raises(ConfigurationError): load_remote(remote)
