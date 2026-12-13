"""Single local owner. Volatile browser-bound OIDC transactions; no stored identity."""
import secrets
import threading
import time

from .oidc import ServiceError


class AgeService:
    def __init__(self, config, oidc, clock=time.time):
        self.config, self.oidc, self.clock = config, oidc, clock
        self.rows, self.starts = {}, []
        self.lock = threading.RLock()

    def _purge(self):
        now = self.clock()
        for key, row in list(self.rows.items()):
            if now >= row['expires']:
                row['state'] = 'expired'
                self._clear(row)
                row.pop('identity', None)
            if now >= row['expires'] + 300:
                del self.rows[key]
        self.starts = [stamp for stamp in self.starts if stamp > now - 60]

    @staticmethod
    def _clear(row):
        for key in ('verifier', 'nonce', 'metadata', 'oauth_state', 'browser'):
            row.pop(key, None)

    def start(self, attributes=None):
        if self.config.get('verification_purpose') == 'pid':
            allowed = {'given_name', 'family_name', 'birthdate', 'place_of_birth', 'portrait'}
            if (not isinstance(attributes, list) or not attributes or
                    not all(isinstance(a, str) and a in allowed for a in attributes) or
                    len(set(attributes)) != len(attributes)):
                raise ServiceError('Choose identity attributes explicitly')
        elif attributes is not None:
            raise ServiceError('Age requests cannot disclose identity')
        with self.lock:
            self._purge()
            if len(self.starts) >= 10 or sum(r['state'] == 'pending' for r in self.rows.values()) >= 3:
                raise ServiceError('Too many requests')
            self.starts.append(self.clock())
            handle, view = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
            self.rows[handle] = {'view': view, 'expires': self.clock() + 300,
                'created': self.clock(), 'state': 'pending', 'started': False,
                **({'attributes': list(attributes)} if attributes is not None else {})}
            return {'verification_id': handle, 'verification_url':
                self.verification_url(view),
                'status': 'pending', 'expires_at': int(self.rows[handle]['expires']), 'poll_after_seconds': 3}

    def verification_url(self, view):
        return f'http://127.0.0.1:{self.config["browser_port"]}/v/{view}'

    def browser(self, token):
        with self.lock:
            self._purge()
            match = next(((handle, row) for handle, row in self.rows.items()
                if secrets.compare_digest(row['view'], token)), None)
            if not match:
                raise ServiceError('Unknown or expired verification')
            return match

    def authorize(self, token, browser):
        with self.lock:
            _, row = self.browser(token)
            if row['state'] != 'pending' or row['started']:
                raise ServiceError('Verification already started')
            row.update(started=True, browser=browser, oauth_state=secrets.token_urlsafe(32),
                nonce=secrets.token_urlsafe(32), verifier=secrets.token_urlsafe(48))
            try:
                return self.oidc.authorize(row)
            except Exception:
                row['state'] = 'failed'
                self._clear(row)
                raise ServiceError('Bridge unavailable') from None

    def callback(self, state, browser, code=None, error=None, issuer=None):
        with self.lock:
            self._purge()
            row = next((r for r in self.rows.values() if r['state'] == 'pending' and
                r.get('oauth_state') and secrets.compare_digest(r['oauth_state'], state) and
                r.get('browser') and secrets.compare_digest(r['browser'], browser)), None)
            if row is None:
                raise ServiceError('Invalid or expired callback')
            row['state'] = 'failed'  # Consume once before any network exchange.
            try:
                if error or not code or (issuer is not None and issuer != self.config['issuer']):
                    raise ServiceError('Verification failed')
                expiry = self.oidc.complete(row, code)
                if self.clock() >= row['expires'] or expiry <= self.clock():
                    row['state'] = 'expired'
                else:
                    row['expires'], row['state'] = expiry, 'verified'
            except Exception:
                pass  # No exception body, code, token or claims in output/logs.
            finally:
                if row['state'] != 'verified':
                    row.pop('identity', None)
                self._clear(row)
            return row['view']

    def status(self, handle):
        with self.lock:
            self._purge()
            row = self.rows.get(handle)
            if not row:
                raise ServiceError('Unknown or expired verification')
            output = {'verification_id': handle, 'status': row['state'],
                'expires_at': int(row['expires']), 'poll_after_seconds': 3}
            if row['state'] == 'verified':
                if self.config.get('verification_purpose') == 'pid':
                    if not isinstance(row.get('identity'), dict):
                        raise ServiceError('Identity unavailable')
                    output.update(identity_verified=True, identity={k: v for k,v in row['identity'].items()
                        if k in row.get('attributes', [])})
                else:
                    output['age_over_18'] = True
            return output
