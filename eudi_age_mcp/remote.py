"""Independent authenticated remote MCP resource server; never imports Hub/bridge."""
import asyncio
import base64
import hashlib
import hmac
import json
import math
import re
import secrets
import stat
import time
from pathlib import Path
from urllib.parse import urlsplit

import httpx
from cryptography.fernet import InvalidToken
from flask import Flask, abort, jsonify, redirect, render_template, request
from joserfc import jwt
from joserfc.jwk import KeySet
import mcp.types as types
from mcp.server import Server
from mcp.server.auth.middleware.auth_context import get_access_token
from mcp.server.auth.provider import AccessToken
from mcp.server.auth.settings import AuthSettings
from mcp.server.transport_security import TransportSecuritySettings
from starlette.middleware.wsgi import WSGIMiddleware
from starlette.routing import Mount

from .config import ConfigurationError
from .hosted import HostedStore, load_web
from .oidc import ServiceError
from .service import AgeService
from .server import tools_for, start_operation, IDENTITY_INSTRUCTIONS

REMOTE_VERSION = '0.3.3'
SCOPE = 'age:verify'

def scope_for(config):
    bridge = config.get('bridge', config)
    return 'identity:verify' if bridge.get('verification_purpose') == 'pid' else SCOPE
OWNER = re.compile(r'^[A-Za-z0-9_-]{43}$')


def https_url(value, origin=False):
    if not isinstance(value, str):
        raise ConfigurationError('Expected HTTPS URL')
    url = urlsplit(value)
    if (url.scheme != 'https' or not url.hostname or url.username is not None or
            url.password is not None or url.query or url.fragment or
            (origin and url.path not in {'', '/'})):
        raise ConfigurationError('Expected explicit HTTPS URL')
    return value.rstrip('/') if origin else value


def load_remote(path):
    path = Path(path)
    if not stat.S_ISREG(path.stat().st_mode) or path.stat().st_mode & 0o077:
        raise ConfigurationError('Use a private 0600 remote configuration')
    data = json.loads(path.read_text())
    for field in ('public_origin', 'oauth_issuer', 'oauth_jwks_uri'):
        data[field] = https_url(data[field], origin=field == 'public_origin')
    prefix = data.get('base_path', '')
    if not isinstance(prefix, str) or (prefix and not re.fullmatch(r'/[a-z][a-z0-9-]{0,31}', prefix)):
        raise ConfigurationError('Use one explicit URL path component or an empty base_path')
    data['base_path'] = prefix
    data['resource'] = data['public_origin'] + prefix + '/mcp'
    clients = data.get('oauth_client_ids')
    if not isinstance(clients, list) or not clients or any(not isinstance(c, str) or not c for c in clients):
        raise ConfigurationError('Explicit OAuth client allowlist required')
    # Keep native loopback and event-demo configuration separate.
    data['bridge'] = load_web(data['bridge_config'], callback_path=prefix + '/callback')
    if data['bridge']['redirect_uri'] != data['public_origin'] + prefix + '/callback':
        raise ConfigurationError('Bridge callback must match the remote origin')
    if data['oauth_issuer'] == data['bridge']['issuer']:
        raise ConfigurationError('MCP caller authentication requires a separate authorization server')
    data['bridge']['base_path'] = prefix
    return data


class JWTVerifier:
    """RS256 access tokens from one configured AS; no token-selected URL fetching."""
    def __init__(self, config, fetch=None):
        self.config, self.fetch = config, fetch
        self.keys, self.until = None, 0
        self.lock = asyncio.Lock()

    async def keyset(self):
        async with self.lock:
            if time.time() >= self.until:
                if self.fetch:
                    data = await self.fetch()
                else:
                    async with httpx.AsyncClient(timeout=5, follow_redirects=False) as client:
                        async with client.stream('GET', self.config['oauth_jwks_uri']) as response:
                            response.raise_for_status()
                            body = b''
                            async for chunk in response.aiter_bytes():
                                body += chunk
                                if len(body) > 131072:
                                    raise ValueError('Oversized JWKS')
                            data = json.loads(body)
                keys = [k for k in data['keys'] if k.get('kty') == 'RSA' and
                        k.get('use', 'sig') == 'sig' and k.get('alg', 'RS256') == 'RS256'
                        and not any(v in k for v in ('d', 'p', 'q'))]
                if not keys or len(keys) > 32:
                    raise ValueError('Invalid JWKS')
                self.keys = KeySet.import_key_set({'keys': keys})
                self.until = time.time() + 60
            return self.keys

    async def verify_token(self, token):
        try:
            if not isinstance(token, str) or len(token) > 16384:
                return None
            decoded = jwt.decode(token, await self.keyset(), algorithms=['RS256'])
            claims = decoded.claims
            jwt.JWTClaimsRegistry(iss={'essential': True, 'value': self.config['oauth_issuer']},
                aud={'essential': True, 'value': self.config['resource']},
                exp={'essential': True}, iat={'essential': True}, sub={'essential': True}).validate(claims)
            now = time.time()
            if ((decoded.header.get('typ') != 'at+jwt' and claims.get('typ') != 'Bearer') or
                    any(type(claims[k]) not in (int, float) or not math.isfinite(claims[k]) for k in ('exp', 'iat')) or
                    claims['exp'] <= now or claims['iat'] > now + 30 or claims['exp'] <= claims['iat'] or
                    not isinstance(claims['sub'], str) or not 1 <= len(claims['sub']) <= 512 or
                    not isinstance(claims.get('scope'), str)):
                return None
            client_id = claims.get('client_id', claims.get('azp'))
            if (client_id not in self.config['oauth_client_ids'] or
                    ('azp' in claims and claims['azp'] != client_id)):
                return None
            scopes = claims['scope'].split()
            if scope_for(self.config) not in scopes:
                return None
            # Never retain raw claims or relay the MCP access token to the bridge.
            return AccessToken(token=token, client_id=client_id, subject=claims['sub'],
                scopes=scopes, expires_at=int(claims['exp']), resource=self.config['resource'])
        except Exception:
            return None


class RemoteStore(HostedStore):
    def __init__(self, *args, **kwargs):
        directory = Path(args[1] if len(args) > 1 else kwargs['directory'])
        if (directory / 'age.sqlite3').exists() and not (directory / 'encryption.key').is_file():
            raise ConfigurationError('Existing remote state requires its original encryption key')
        super().__init__(*args, **kwargs)
        self.ownership_key = (self.database.parent / "encryption.key").read_bytes()

    def owner(self, access, issuer=""):
        if access is None or not access.subject or scope_for(self.config) not in access.scopes:
            raise ServiceError('Authentication required')
        payload = json.dumps([issuer, access.client_id, access.subject], separators=(',', ':')).encode()
        return base64.urlsafe_b64encode(
            hmac.new(self.ownership_key, b'mcp-owner-v1\0' + payload, hashlib.sha256).digest()).decode().rstrip('=')

    def ticket(self, owner, view):
        return self.cipher.encrypt(json.dumps({'owner':owner, 'view':view}).encode()).decode()

    def open_ticket(self, token):
        try:
            if len(token) > 2048:
                raise ValueError()
            data = json.loads(self.cipher.decrypt(token.encode(), ttl=300))
            if set(data) != {'owner', 'view'} or not all(OWNER.fullmatch(data[k]) for k in data):
                raise ValueError()
            return data['owner'], data['view']
        except (ValueError, TypeError, InvalidToken):
            raise ServiceError('Invalid or expired browser link') from None

    def operate(self, owner, operation):
        if not isinstance(owner, str) or not OWNER.fullmatch(owner):
            raise ServiceError('Invalid owner')
        store = self
        class RemoteAgeService(AgeService):
            def verification_url(self, view):
                return self.config['web_origin'] + self.config.get('base_path', '') + '/v/' + store.ticket(owner, view)
        failed = False
        with self.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            db.execute('DELETE FROM owners WHERE expires <= ?', (self.clock(),))
            row = db.execute('SELECT payload FROM owners WHERE owner=?', (owner,)).fetchone()
            service = RemoteAgeService(self.config, self.oidc_factory(self.config), self.clock)
            if row:
                state = json.loads(self.cipher.decrypt(row[0].encode()))
                service.rows, service.starts = state['rows'], state['starts']
            service._purge()
            try:
                result = operation(service)
            except ServiceError:
                failed, result = True, None
            payload = self.cipher.encrypt(json.dumps({'rows':service.rows, 'starts':service.starts}).encode()).decode()
            db.execute('INSERT OR REPLACE INTO owners VALUES (?,?,?)', (owner, payload, self.clock()+900))
        if failed:
            raise ServiceError('Verification unavailable or expired')
        return result


def browser_app(store):
    prefix = store.config.get('base_path', '')
    app = Flask(__name__, static_url_path=prefix + '/static')
    origin = store.config['web_origin']
    app.config.update(MAX_CONTENT_LENGTH=4096, PROPAGATE_EXCEPTIONS=False)
    app.logger.disabled = True
    suffix = '-' + hashlib.sha256(prefix.encode()).hexdigest()[:12] if prefix else ''
    cookie = '__Host-eudi-age-browser' + suffix
    return_cookie = '__Host-eudi-age-return-' + suffix

    @app.before_request
    def protect():
        if request.host != urlsplit(origin).netloc or (request.headers.get('Origin') and request.headers['Origin'] != origin):
            abort(403)

    @app.after_request
    def headers(response):
        response.headers.update({'Cache-Control':'no-store', 'Referrer-Policy':'same-origin',
            'X-Content-Type-Options':'nosniff', 'X-Frame-Options':'DENY', 'X-Robots-Tag':'noindex, nofollow',
            'Content-Security-Policy':"default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self' " + store.config['issuer']})
        return response

    @app.errorhandler(ServiceError)
    def error(_):
        return 'Verification unavailable or expired. / Vérification indisponible ou expirée.', 400

    @app.get(prefix + '/v/<token>')
    def verification(token):
        owner, view = store.open_ticket(token)
        row = store.operate(owner, lambda s: s.browser(view)[1])
        browser = request.cookies.get(cookie) or secrets.token_urlsafe(32)
        response = app.make_response(render_template('verification.html', token=token, row=row,
            lang='en' if request.args.get('lang') == 'en' else 'fr', browser=browser))
        response.set_cookie(cookie, browser, secure=True, httponly=True, samesite='Lax', max_age=600, path='/')
        return response

    @app.post(prefix + '/v/<token>/start')
    def start(token):
        owner, view = store.open_ticket(token)
        browser = request.cookies.get(cookie, '')
        if not browser or not secrets.compare_digest(browser, request.form.get('browser', '')):
            abort(403)
        def authorize(service):
            url = service.authorize(view, browser)
            return url, service.browser(view)[1]['oauth_state']
        url, state = store.operate(owner, authorize)
        response = redirect(url, code=303)
        # Encrypted return routing, one cookie per transaction; parallel checks stay separate.
        name = return_cookie + hashlib.sha256(state.encode()).hexdigest()[:24]
        response.set_cookie(name, store.ticket(owner, view), secure=True, httponly=True,
            samesite='Lax', max_age=300, path='/')
        return response

    @app.get(prefix + '/callback')
    def callback():
        if (any(len(request.args.getlist(k)) != 1 for k in request.args) or
                bool(request.args.get('code')) == bool(request.args.get('error')) or
                len(request.args.get('code', '')) > 4096 or len(request.args.get('state', '')) > 256):
            abort(400)
        state = request.args.get('state', '')
        name = return_cookie + hashlib.sha256(state.encode()).hexdigest()[:24]
        token = request.cookies.get(name, '')
        owner, _ = store.open_ticket(token)
        view = store.operate(owner, lambda s: s.callback(state, request.cookies.get(cookie, ''),
            request.args.get('code'), request.args.get('error'), request.args.get('iss')))
        response = redirect(prefix + '/v/' + store.ticket(owner, view), code=303)
        response.delete_cookie(name, secure=True, httponly=True, samesite='Lax', path='/')
        return response

    @app.get(prefix + '/v/<token>/status')
    def status(token):
        owner, view = store.open_ticket(token)
        result = store.operate(owner, lambda s: s.status(s.browser(view)[0]))
        return jsonify({k:v for k,v in result.items() if k != 'verification_id'})

    return app


def create_app(config, store=None, verifier=None):
    store = store or RemoteStore(config['bridge'], config['state_directory'])
    verifier = verifier or JWTVerifier(config)

    async def listed(context, params):
        # Native and remote contracts share exactly the same two public tools.
        tools = [t.model_copy(update={'description':t.description.replace('local MCP process', 'authenticated connection')}) for t in tools_for(config['bridge'])]
        return types.ListToolsResult(tools=tools)

    async def called(context, params):
        try:
            owner = store.owner(get_access_token(), config['oauth_issuer'])
            args = params.arguments or {}
            if params.name in {'start_age_verification', 'start_identity_verification'}:
                operation = lambda s: start_operation(s, params.name, args)
            elif params.name == 'get_verification_status' and set(args) == {'verification_id'} and isinstance(args['verification_id'], str):
                operation = lambda s: s.status(args['verification_id'])
            else:
                raise ServiceError('Invalid tool arguments')
            data = await asyncio.to_thread(store.operate, owner, operation)
            return types.CallToolResult(content=[types.TextContent(text=json.dumps(data))], structuredContent=data)
        except Exception:
            return types.CallToolResult(isError=True, content=[types.TextContent(text='Verification unavailable or expired. No proof has been confirmed.')])

    server = Server('eudi-wallet-age-remote', version=REMOTE_VERSION,
        instructions=IDENTITY_INSTRUCTIONS if config['bridge'].get('verification_purpose') == 'pid' else 'Ask for approval before starting. Show the private HTTPS verification link. The user operates their Wallet. Poll no faster than every 3 seconds. Only verified with age_over_18=true confirms age, not identity or account login.',
        on_list_tools=listed, on_call_tool=called,
        get_tool_input_schema=lambda name: next((t.input_schema for t in tools_for(config['bridge']) if t.name == name), None))
    app = server.streamable_http_app(streamable_http_path=config.get('base_path', '') + '/mcp',
        stateless_http=True, json_response=True,
        max_request_body_size=16384, auth=AuthSettings(issuer_url=config['oauth_issuer'],
            resource_server_url=config['resource'], required_scopes=[scope_for(config)], validate_token_resource=True),
        token_verifier=verifier, transport_security=TransportSecuritySettings(
            allowed_hosts=[urlsplit(config['public_origin']).netloc],
            allowed_origins=[config['public_origin'], 'https://chatgpt.com', 'https://claude.ai']))
    app.routes.append(Mount('/', app=WSGIMiddleware(browser_app(store))))
    return app
