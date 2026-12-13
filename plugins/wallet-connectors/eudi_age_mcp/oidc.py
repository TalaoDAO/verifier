"""OIDC relying party. Credential verification remains exclusively in the bridge."""
import base64
import hashlib
import json
import math
import secrets
import time
from urllib.parse import quote, urlencode, urlsplit

import requests
from joserfc import jwt
from joserfc.jwk import KeySet


class ServiceError(Exception):
    pass


def b64(value):
    return base64.urlsafe_b64encode(value).rstrip(b'=').decode()


class OIDCClient:
    def __init__(self, config, clock=time.time):
        self.config, self.clock = config, clock
        self.http = requests.Session()
        self.http.trust_env = False

    def call(self, method, url, **kwargs):
        issuer = urlsplit(self.config['issuer'])
        parsed = urlsplit(url)
        if (parsed.scheme != 'https' or parsed.netloc != issuer.netloc or parsed.username is not None or
                parsed.password is not None or parsed.fragment):
            raise ServiceError('Invalid provider endpoint')
        try:
            with self.http.request(method, url, headers={'Accept': 'application/json', **kwargs.pop('headers', {})},
                    timeout=(3, 10), allow_redirects=False, stream=True, **kwargs) as response:
                if response.status_code != 200:
                    raise ServiceError('Bridge unavailable')
                raw = bytearray()
                for chunk in response.iter_content(8192):
                    raw.extend(chunk)
                    if len(raw) > 512_000:
                        raise ServiceError('Invalid provider response')
                result = json.loads(raw)
                if not isinstance(result, dict):
                    raise ServiceError('Invalid provider response')
                return result
        except (requests.RequestException, ValueError, TypeError):
            raise ServiceError('Bridge unavailable') from None

    def discovery(self):
        data = self.call('GET', self.config['issuer'] + '/.well-known/openid-configuration')
        if (data.get('issuer') != self.config['issuer'] or
                'S256' not in data.get('code_challenge_methods_supported', []) or
                'RS256' not in data.get('id_token_signing_alg_values_supported', []) or
                'code' not in data.get('response_types_supported', []) or
                self.config.get('token_endpoint_auth_method', 'none') not in data.get('token_endpoint_auth_methods_supported', [])):
            raise ServiceError('Incompatible bridge')
        for key in ('authorization_endpoint', 'token_endpoint', 'jwks_uri', 'userinfo_endpoint'):
            endpoint = urlsplit(data.get(key, ''))
            if (endpoint.scheme != 'https' or endpoint.netloc != urlsplit(self.config['issuer']).netloc or
                    endpoint.username is not None or endpoint.password is not None or endpoint.fragment):
                raise ServiceError('Invalid provider endpoint')
        return data

    def authorize(self, row):
        row['metadata'] = self.discovery()
        parameters = {
            'client_id': self.config['client_id'], 'redirect_uri': self.config['redirect_uri'],
            'response_type': 'code', 'scope': self.config.get('scope', 'openid age_verification'), 'state': row['oauth_state'],
            'nonce': row['nonce'], 'code_challenge': b64(hashlib.sha256(row['verifier'].encode()).digest()),
            'code_challenge_method': 'S256'}
        if row.get('language') in {'fr', 'en'}:
            parameters['ui_locales'] = row['language']
        return row['metadata']['authorization_endpoint'] + '?' + urlencode(parameters)

    def complete(self, row, code):
        metadata = row['metadata']
        data = {
            'grant_type': 'authorization_code', 'client_id': self.config['client_id'],
            'redirect_uri': self.config['redirect_uri'], 'code': code, 'code_verifier': row['verifier']}
        method = self.config.get('token_endpoint_auth_method', 'none')
        headers = {}
        if method == 'client_secret_post':
            data['client_secret'] = self.config['client_secret']
        elif method == 'client_secret_basic':
            identity = quote(self.config['client_id'], safe='') + ':' + quote(self.config['client_secret'], safe='')
            headers['Authorization'] = 'Basic ' + base64.b64encode(identity.encode()).decode()
        elif method != 'none':
            raise ServiceError('Unsupported client authentication')
        tokens = self.call('POST', metadata['token_endpoint'], data=data, headers=headers)
        access, encoded = tokens.get('access_token'), tokens.get('id_token')
        if (tokens.get('token_type', '').lower() != 'bearer' or not isinstance(access, str) or
                not access or len(access) > 8192 or not isinstance(encoded, str) or len(encoded) > 65536 or
                any(ord(c) < 33 or ord(c) > 126 for c in access)):
            raise ServiceError('Invalid token response')
        keys = self.call('GET', metadata['jwks_uri']).get('keys')
        if not isinstance(keys, list):
            raise ServiceError('Invalid signing keys')
        selected = [key for key in keys if isinstance(key, dict) and key.get('kty') == 'RSA' and
            key.get('use', 'sig') == 'sig' and key.get('alg', 'RS256') == 'RS256' and 'd' not in key]
        try:
            token = jwt.decode(encoded, KeySet.import_key_set({'keys': selected}), algorithms=['RS256'])
            claims = token.claims
            jwt.JWTClaimsRegistry(iss={'essential': True, 'value': self.config['issuer']},
                aud={'essential': True, 'value': self.config['client_id']}, exp={'essential': True},
                iat={'essential': True}, sub={'essential': True},
                nonce={'essential': True, 'value': row['nonce']}).validate(claims)
            now = self.clock()
            if (not isinstance(claims['sub'], str) or not claims['sub'] or
                    any(type(claims[k]) not in {int, float} or not math.isfinite(claims[k]) for k in ('iat', 'exp')) or
                    claims['iat'] < row['created'] - 30 or claims['iat'] > now + 30 or
                    claims['exp'] <= now or claims['exp'] <= claims['iat'] or
                    (isinstance(claims['aud'], list) and len(claims['aud']) > 1 and claims.get('azp') != self.config['client_id']) or
                    ('azp' in claims and claims['azp'] != self.config['client_id']) or
                    (self.config.get('verification_purpose') != 'pid' and claims.get('age_over_18') is not True) or
                    not isinstance(claims.get('at_hash'), str) or
                    not secrets.compare_digest(claims['at_hash'], b64(hashlib.sha256(access.encode()).digest()[:16]))):
                raise ValueError()
        except Exception:
            raise ServiceError('Wallet proof could not be confirmed') from None
        user = self.call('GET', metadata['userinfo_endpoint'], headers={'Authorization': 'Bearer ' + access})
        if user.get('sub') != claims['sub'] or (self.config.get('verification_purpose') != 'pid' and user.get('age_over_18') is not True):
            raise ServiceError('Wallet proof could not be confirmed')
        if self.config.get('verification_purpose') == 'pid':
            row['identity'] = {k:v for k,v in identity_attributes(user).items() if k in row.get('attributes', [])}
        return min(claims['exp'], row['expires'])


def identity_attributes(user):
    """Project only the explicitly disclosed standard PID attributes, never tokens/sub."""
    from datetime import date
    import re
    import unicodedata
    def text(value):
        if (not isinstance(value, str) or not value.strip() or len(value) > 512 or
                any(unicodedata.category(c).startswith('C') for c in value)):
            raise ServiceError('Invalid identity attribute')
        return value
    result = {key: text(user.get(key)) for key in ('given_name', 'family_name', 'birthdate')}
    if not re.fullmatch(r'\d{4}-\d{2}-\d{2}', result['birthdate']):
        raise ServiceError('Invalid identity date')
    try:
        date.fromisoformat(result['birthdate'])
    except ValueError:
        raise ServiceError('Invalid identity date') from None
    place = user.get('place_of_birth')
    if isinstance(place, dict) and place and set(place) <= {'country', 'region', 'locality'}:
        if not any(isinstance(v, str) and v.strip() for v in place.values()):
            raise ServiceError('Invalid birthplace')
        result['place_of_birth'] = {k: (text(v) if v != '' else '') for k,v in place.items()}
    else:
        # France Identité's legacy label is deliberately not rewritten as a locality.
        extension = user.get('pid_claims', {})
        if not isinstance(extension, dict):
            raise ServiceError('Invalid birthplace')
        result['place_of_birth'] = text(extension.get('birth_place'))
    portrait = user.get('portrait')
    if portrait is not None:
        if not isinstance(portrait, str) or not re.fullmatch(r'[A-Za-z0-9_-]+={0,2}', portrait):
            raise ServiceError('Invalid portrait encoding')
        try:
            raw = base64.b64decode(portrait.rstrip('=') + '=' * (-len(portrait.rstrip('=')) % 4), altchars=b'-_', validate=True)
        except ValueError:
            raise ServiceError('Invalid portrait encoding') from None
        if not raw or len(raw) > 350_000:
            raise ServiceError('Invalid portrait size')
        # Preserve verified bytes, including JPEG 2000; never fetch URLs or transcode.
        result['portrait'] = portrait
    return result
