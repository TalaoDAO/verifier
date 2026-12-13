import hashlib
import json
import re
import time
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import pytest
from joserfc import jwt
from joserfc.jwk import RSAKey

from eudi_age_mcp.config import ConfigurationError, load
from eudi_age_mcp.oidc import OIDCClient, ServiceError, b64
from eudi_age_mcp.service import AgeService
from eudi_age_mcp.web import create_app

CONFIG = {'issuer': 'https://login.example', 'client_id': 'free-fixture', 'client_secret': '',
    'redirect_uris': ['http://127.0.0.1:5088/callback'], 'redirect_uri': 'http://127.0.0.1:5088/callback',
    'token_endpoint_auth_method': 'none', 'scope': 'openid age_verification', 'response_type': 'code',
    'code_challenge_method': 'S256', 'verification_purpose': 'age_verification', 'browser_port': 5088}
BASE = 'http://127.0.0.1:5088'


class FakeOIDC:
    def __init__(self, clock): self.clock, self.calls = clock, 0
    def authorize(self, row): return 'https://login.example/authorize?state=' + row['oauth_state']
    def complete(self, row, code):
        self.calls += 1
        assert code == 'fixture-code'
        return min(row['expires'], self.clock[0] + 60)


@pytest.fixture
def setup():
    clock = [time.time()]
    oidc = FakeOIDC(clock)
    return AgeService(CONFIG, oidc, lambda: clock[0]), oidc, clock


def begin(service):
    result = service.start()
    view = result['verification_url'].split('/')[-1]
    service.authorize(view, 'fixture-browser')
    row = service.rows[result['verification_id']]
    return result, view, row['oauth_state']


def test_minimal_output_callback_consumption_and_expiry(setup):
    service, oidc, clock = setup
    start, view, state = begin(service)
    assert service.status(start['verification_id'])['status'] == 'pending'
    with pytest.raises(ServiceError): service.callback(state, 'other-browser', 'fixture-code')
    assert oidc.calls == 0
    assert service.callback(state, 'fixture-browser', 'fixture-code') == view
    result = service.status(start['verification_id'])
    assert result['status'] == 'verified' and result['age_over_18'] is True
    assert not set(service.rows[start['verification_id']]) & {'verifier', 'nonce', 'oauth_state', 'browser'}
    assert set(result) == {'verification_id', 'status', 'expires_at', 'poll_after_seconds', 'age_over_18'}
    with pytest.raises(ServiceError): service.callback(state, 'fixture-browser', 'fixture-code')
    clock[0] += 61
    assert service.status(start['verification_id'])['status'] == 'expired'
    clock[0] += 300
    with pytest.raises(ServiceError): service.status(start['verification_id'])


@pytest.mark.parametrize('changes', [{'error':'access_denied'}, {'issuer':'https://evil.example'}, {'code':None}])
def test_denied_or_mixed_up_callbacks_never_confirm(setup, changes):
    service, oidc, _ = setup
    start, view, state = begin(service)
    service.callback(state, 'fixture-browser', **({'code':'fixture-code'} | changes))
    assert service.status(start['verification_id'])['status'] == 'failed'
    assert oidc.calls == 0


def test_slow_exchange_cannot_extend_deadline(setup):
    service, oidc, clock = setup
    start, _, state = begin(service)
    def slow(row, code):
        clock[0] += 301
        return clock[0] + 300
    oidc.complete = slow
    service.callback(state, 'fixture-browser', 'fixture-code')
    assert service.status(start['verification_id'])['status'] == 'expired'


def test_quotas_owner_and_single_start(setup):
    service, oidc, clock = setup
    start, view, _ = begin(service)
    with pytest.raises(ServiceError): service.authorize(view, 'other')
    other = AgeService(CONFIG, oidc)
    with pytest.raises(ServiceError): other.status(start['verification_id'])
    service.start(); service.start()
    with pytest.raises(ServiceError): service.start()
    for row in service.rows.values(): row['state'] = 'failed'
    for _ in range(7):
        result = service.start(); service.rows[result['verification_id']]['state'] = 'failed'
    with pytest.raises(ServiceError): service.start()
    clock[0] += 61
    service.start()


def test_browser_csrf_cookie_callback_and_private_headers(setup):
    service, oidc, _ = setup
    start = service.start()
    url = urlsplit(start['verification_url']).path
    client = create_app(service).test_client()
    page = client.get(url, base_url=BASE)
    assert page.status_code == 200 and b'Web3 Digital Wallet (Talao)' in page.data
    for lang in ('fr', 'en'):
        legal_page = client.get(url + '?lang=' + lang, base_url=BASE)
        assert 'https://wallet-connectors.com/privacy/?lang=' + lang in legal_page.text
        assert 'https://wallet-connectors.com/terms/?lang=' + lang in legal_page.text
    for key, value in [('Cache-Control','no-store'), ('Referrer-Policy','no-referrer'), ('X-Robots-Tag','noindex, nofollow')]:
        assert page.headers[key] == value
    assert 'HttpOnly' in page.headers['Set-Cookie'] and 'SameSite=Lax' in page.headers['Set-Cookie']
    csrf = re.search(r'name="browser" value="([^"]+)"', page.text).group(1)
    assert client.post(url + '/start', base_url=BASE).status_code == 403
    response = client.post(url + '/start', data={'browser':csrf}, base_url=BASE)
    state = parse_qs(urlsplit(response.location).query)['state'][0]
    stranger = create_app(service).test_client()
    callback = '/callback?state=' + state + '&code=fixture-code'
    assert stranger.get(callback, base_url=BASE).status_code == 400
    response = client.get(callback, base_url=BASE)
    assert response.status_code == 303 and response.location == url
    assert client.get(callback, base_url=BASE).status_code == 400
    assert client.get(url + '/status', base_url=BASE).json['age_over_18'] is True
    assert client.get(url, base_url='http://evil.example:5088').status_code == 403
    assert client.get(url, base_url=BASE, headers={'Origin':'https://evil.example'}).status_code == 403


@pytest.mark.parametrize('changes', [
    {'issuer':'http://login.example'}, {'issuer':'https://user:pass@login.example'},
    {'token_endpoint_auth_method':'client_secret_basic'}, {'scope':'openid profile'},
    {'verification_purpose':'identity'}, {'redirect_uris':['http://localhost:5088/callback']},
    {'redirect_uris':['http://127.0.0.1:5088/other']}, {'redirect_uris':['http://127.0.0.1:5088/callback?x=1']},
    {'redirect_uris':['http://192.168.1.2:5088/callback']}, {'client_secret':'not-for-native'}])
def test_config_rejects_wrong_client(tmp_path, changes):
    path = tmp_path / 'private.json'
    path.write_text(json.dumps(CONFIG | changes)); path.chmod(0o600)
    with pytest.raises(ConfigurationError): load(path)


def test_config_accepts_download_without_extra_fields(tmp_path):
    path = tmp_path / 'download.json'
    export = {k:v for k,v in CONFIG.items() if k not in {'browser_port', 'redirect_uri'}}
    path.write_text(json.dumps(export)); path.chmod(0o600)
    assert load(path) == CONFIG
    path.chmod(0o644)
    with pytest.raises(ConfigurationError): load(path)


@pytest.fixture
def rp():
    client = OIDCClient(CONFIG)
    key = RSAKey.generate_key(2048, parameters={'kid':'fixture'})
    now = int(time.time())
    row = {'created':now, 'expires':now+300, 'nonce':'nonce-fixture', 'verifier':'v'*64,
        'oauth_state':'state-fixture'}
    metadata = {'issuer':CONFIG['issuer'], 'code_challenge_methods_supported':['S256'],
        'id_token_signing_alg_values_supported':['RS256'], 'response_types_supported':['code'],
        'token_endpoint_auth_methods_supported':['none'], **{k:CONFIG['issuer']+'/'+k for k in (
            'authorization_endpoint','token_endpoint','jwks_uri','userinfo_endpoint')}}
    claims = {'iss':CONFIG['issuer'], 'aud':CONFIG['client_id'], 'sub':'ephemeral-fixture',
        'nonce':row['nonce'], 'iat':now, 'exp':now+120, 'age_over_18':True,
        'at_hash': b64(hashlib.sha256(b'access-fixture').digest()[:16])}
    user = {'sub':claims['sub'], 'age_over_18':True}
    calls = []
    def call(method, url, **kw):
        calls.append((method,url,kw))
        if url.endswith('openid-configuration'): return metadata
        if url.endswith('/token_endpoint'):
            return {'access_token':'access-fixture', 'token_type':'Bearer',
                'id_token':jwt.encode({'alg':'RS256','kid':'fixture'}, claims, key)}
        if url.endswith('/jwks_uri'): return {'keys':[key.as_dict(private=False)]}
        if url.endswith('/userinfo_endpoint'): return user
        raise AssertionError(url)
    client.call = call
    return client, row, metadata, claims, user, calls


def test_oidc_real_signed_tokens_pkce_and_userinfo(rp):
    client, row, metadata, claims, user, calls = rp
    auth = client.authorize(row)
    query = parse_qs(urlsplit(auth).query)
    assert query['code_challenge'] == [b64(hashlib.sha256(row['verifier'].encode()).digest())]
    assert query['scope'] == ['openid age_verification'] and 'client_secret' not in query
    assert client.complete(row, 'fixture-code') == claims['exp']
    payload = next(kw['data'] for method,url,kw in calls if method == 'POST')
    assert payload['code_verifier'] == row['verifier'] and payload['client_id'] == CONFIG['client_id']
    assert not set(payload) & {'client_secret', 'hub_api_key'}


@pytest.mark.parametrize('field,value', [('iss','https://evil.example'), ('aud','other-client'),
    ('nonce','wrong'), ('age_over_18',False), ('age_over_18',1), ('at_hash','wrong'),
    ('exp',0), ('iat',9999999999), ('sub',''), ('azp','other-client')])
def test_oidc_rejects_invalid_signed_claims(rp, field, value):
    client,row,_,claims,_,_ = rp
    client.authorize(row)
    claims[field] = value
    with pytest.raises(ServiceError): client.complete(row, 'fixture-code')


def test_oidc_rejects_bad_signature_userinfo_and_discovery(rp):
    client,row,metadata,claims,user,_ = rp
    client.authorize(row)
    user['sub'] = 'different'
    with pytest.raises(ServiceError): client.complete(row, 'fixture-code')
    user['sub'] = claims['sub']; user['age_over_18'] = 1
    with pytest.raises(ServiceError): client.complete(row, 'fixture-code')
    metadata['token_endpoint'] = 'https://evil.example/token'
    with pytest.raises(ServiceError): client.authorize(row)



def test_oidc_rejects_signature_from_unpublished_key(rp):
    client,row,_,_,_,_ = rp
    client.authorize(row)
    original = client.call
    wrong = RSAKey.generate_key(2048,parameters={'kid':'fixture'})
    def call(method,url,**kw):
        if url.endswith('/jwks_uri'): return {'keys':[wrong.as_dict(private=False)]}
        return original(method,url,**kw)
    client.call = call
    with pytest.raises(ServiceError): client.complete(row,'fixture-code')


def test_transport_no_api_key_no_redirects_same_origin_only():
    client = OIDCClient(CONFIG)
    calls = []
    class Reply:
        status_code = 200
        def __enter__(self): return self
        def __exit__(self,*args): pass
        def iter_content(self,size): yield b'{}'
    def request(*args,**kw): calls.append((args,kw)); return Reply()
    client.http.request = request
    client.call('GET', CONFIG['issuer'] + '/jwks')
    assert calls[0][1]['allow_redirects'] is False and 'X-API-Key' not in calls[0][1]['headers']
    assert client.http.trust_env is False
    with pytest.raises(ServiceError): client.call('GET','https://evil.example/jwks')
    Reply.status_code = 302
    with pytest.raises(ServiceError): client.call('GET',CONFIG['issuer'] + '/jwks')


def test_package_excludes_private_files_and_is_deterministic(tmp_path):
    import importlib.util
    import zipfile
    path = Path(__file__).resolve().parents[1] / 'build.py'
    spec = importlib.util.spec_from_file_location('mcp_build',path)
    module = importlib.util.module_from_spec(spec); spec.loader.exec_module(module)
    a,b = tmp_path/'one.zip', tmp_path/'two.zip'
    module.build(a); module.build(b)
    assert a.read_bytes() == b.read_bytes()
    with zipfile.ZipFile(a) as archive:
        names = archive.namelist()
        assert all(n.startswith('eudi-wallet-age-mcp/') for n in names)
        assert not any(n.endswith('/config.json') or 'secrets' in n or '__pycache__' in n or n.endswith('/hub.py') for n in names)
        assert 'eudi-wallet-age-mcp/INTEGRATIONS.md' in names
        assert 'eudi-wallet-age-mcp/web_worker.py' in names


@pytest.mark.parametrize('method',['client_secret_basic','client_secret_post'])
def test_web_client_authentication_preserves_pkce_and_signed_age_validation(rp,method):
    client,row,metadata,claims,_,calls=rp
    client.config=CONFIG | {'token_endpoint_auth_method':method,'client_secret':'fixture:secret'}
    metadata['token_endpoint_auth_methods_supported'].append(method)
    client.authorize(row)
    assert client.complete(row,'fixture-code')==claims['exp']
    payload=next(kw for action,_,kw in calls if action=='POST')
    assert payload['data']['code_verifier']==row['verifier']
    if method=='client_secret_basic':
        assert payload['headers']['Authorization'].startswith('Basic ')
        assert 'client_secret' not in payload['data']
    else:
        assert payload['data']['client_secret']=='fixture:secret'
        assert 'Authorization' not in payload['headers']


def test_hosted_language_is_forwarded_to_bridge(rp):
    client,row,*_=rp
    row['language']='en'
    assert parse_qs(urlsplit(client.authorize(row)).query)['ui_locales']==['en']
