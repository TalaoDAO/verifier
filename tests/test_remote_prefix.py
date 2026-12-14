import asyncio
import hashlib
import json
from urllib.parse import urlsplit, parse_qs

import anyio
import httpx
import pytest
from mcp.server.auth.provider import AccessToken

from eudi_age_mcp.config import ConfigurationError
from eudi_age_mcp.remote import RemoteStore, browser_app, create_app, load_remote
from test_remote import settings
from test_hosted import FakeOIDC


def prefixed(tmp_path, purpose):
    cfg = settings(tmp_path)
    prefix = '/identity' if purpose == 'pid' else '/age'
    bridge = cfg['bridge'] | {'base_path':prefix, 'verification_purpose':purpose,
        'scope':'openid profile' if purpose == 'pid' else 'openid age_verification',
        'redirect_uri':cfg['public_origin']+prefix+'/callback',
        'redirect_uris':[cfg['public_origin']+prefix+'/callback']}
    return cfg | {'base_path':prefix, 'resource':cfg['public_origin']+prefix+'/mcp','bridge':bridge}


@pytest.mark.parametrize('purpose',['age_verification','pid'])
def test_prefixed_http_metadata_tools_browser_and_callback(tmp_path,purpose):
    cfg=prefixed(tmp_path,purpose); prefix=cfg['base_path']; scope='identity:verify' if purpose=='pid' else 'age:verify'
    class IdentityOIDC(FakeOIDC):
        def complete(self,row,code):
            if purpose=='pid': row['identity']={'given_name':'Fixture'}
            return super().complete(row,code)
    store=RemoteStore(cfg['bridge'],cfg['state_directory'],IdentityOIDC)
    class Verifier:
        async def verify_token(self,token):
            if token!='fixture': return None
            return AccessToken(token=token,client_id='chatgpt-age',subject='owner',scopes=[scope],resource=cfg['resource'])
    app=create_app(cfg,store,Verifier())
    async def scenario():
        with anyio.fail_after(15):
            async with app.router.lifespan_context(app):
                async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),base_url=cfg['public_origin']) as client:
                    body={'jsonrpc':'2.0','id':1,'method':'tools/list','params':{}}
                    denied=await client.post(prefix+'/mcp',json=body)
                    assert denied.status_code==401
                    metadata_path='/.well-known/oauth-protected-resource'+prefix+'/mcp'
                    assert metadata_path in denied.headers['www-authenticate']
                    meta=await client.get(metadata_path)
                    assert meta.status_code==200 and meta.json()['resource']==cfg['resource']
                    headers={'Accept':'application/json, text/event-stream','Authorization':'Bearer fixture'}
                    listed=await client.post(prefix+'/mcp',headers=headers,json=body)
                    start='start_identity_verification' if purpose=='pid' else 'start_age_verification'
                    assert [t['name'] for t in listed.json()['result']['tools']]==[start,'get_verification_status']
                    body.update(method='tools/call',params={'name':start,'arguments':{'attributes':['given_name']} if purpose=='pid' else {}})
                    response=await client.post(prefix+'/mcp',headers=headers,json=body)
                    result=response.json()['result']['structuredContent']
                    assert result['verification_url'].startswith(cfg['public_origin']+prefix+'/v/')
                    return result
    result=asyncio.run(scenario())
    browser=browser_app(store).test_client(); link=urlsplit(result['verification_url']).path
    page=browser.get(link,base_url=cfg['public_origin'])
    assert page.status_code==200 and prefix+'/static/age.js' in page.text
    assert page.headers['Referrer-Policy']=='same-origin'
    assert "form-action 'self' "+cfg['bridge']['issuer'] in page.headers['Content-Security-Policy']
    cookie_name='__Host-eudi-age-browser-'+hashlib.sha256(prefix.encode()).hexdigest()[:12]
    cookie=browser.get_cookie(cookie_name,domain='mcp.example')
    assert cookie and cookie.secure and cookie.http_only
    for origin in ('null','https://foreign.example'):
        assert browser.post(link+'/start',base_url=cfg['public_origin'],headers={'Origin':origin},data={'browser':cookie.value}).status_code==403
    auth=browser.post(link+'/start',base_url=cfg['public_origin'],headers={'Origin':cfg['public_origin']},data={'browser':cookie.value})
    assert auth.status_code==303
    state=parse_qs(urlsplit(auth.location).query)['state'][0]
    done=browser.get(prefix+'/callback?state='+state+'&code=fixture-code',base_url=cfg['public_origin'])
    assert done.status_code==303 and done.location.startswith(prefix+'/v/')
    status=browser.get(done.location+'/status',base_url=cfg['public_origin'])
    assert status.json['status']=='verified'
    assert status.json.get('identity')=={'given_name':'Fixture'} if purpose=='pid' else status.json['age_over_18'] is True
    assert browser.get('/callback?state='+state+'&code=fixture-code',base_url=cfg['public_origin']).status_code==404


@pytest.mark.parametrize('prefix',['/age/','//age','/age/identity','/../age','/age?x=1',42])
def test_base_path_must_be_one_safe_component(tmp_path,prefix):
    cfg=prefixed(tmp_path,'age_verification');bridge=tmp_path/'bridge.json';bridge.write_text(json.dumps(cfg['bridge']));bridge.chmod(0o600)
    data={k:v for k,v in cfg.items() if k not in {'bridge','resource'}}|{'bridge_config':str(bridge),'base_path':prefix}
    private=tmp_path/'remote.json';private.write_text(json.dumps(data));private.chmod(0o600)
    with pytest.raises(ConfigurationError):load_remote(private)


def test_loaded_prefix_requires_exact_callback(tmp_path):
    cfg=prefixed(tmp_path,'pid');bridge=tmp_path/'bridge.json';bridge.write_text(json.dumps(cfg['bridge']));bridge.chmod(0o600)
    data={k:v for k,v in cfg.items() if k not in {'bridge','resource'}}|{'bridge_config':str(bridge)}
    private=tmp_path/'remote.json';private.write_text(json.dumps(data));private.chmod(0o600)
    loaded=load_remote(private)
    assert loaded['resource'].endswith('/identity/mcp') and loaded['bridge']['base_path']=='/identity'
    value=cfg['bridge']|{'redirect_uris':[cfg['public_origin']+'/callback']}
    bridge.write_text(json.dumps(value))
    with pytest.raises(ConfigurationError):load_remote(private)
