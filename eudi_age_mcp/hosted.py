"""Private hosted configuration and persistent state. No Hub runtime imports."""
import json
import os
import re
import sqlite3
import stat
import tempfile
import time
from pathlib import Path
from urllib.parse import urlsplit

from cryptography.fernet import Fernet

from .config import ConfigurationError
from .oidc import OIDCClient, ServiceError
from .service import AgeService


def load_web(path, *, callback_path="/mcp-demo/callback"):
    path = Path(path)
    if not stat.S_ISREG(path.stat().st_mode) or path.stat().st_mode & 0o077:
        raise ConfigurationError('Use a private 0600 bridge JSON')
    data = json.loads(path.read_text())
    if not isinstance(data, dict):
        raise ConfigurationError('Invalid bridge configuration')
    # Bridge exports use 'identity'; keep 'pid' as the internal purpose name.
    if data.get('verification_purpose') == 'identity':
        data['verification_purpose'] = 'pid'
    uris = data.get('redirect_uris')
    if not isinstance(uris, list) or len(uris) != 1 or not isinstance(uris[0], str):
        raise ConfigurationError('One HTTPS callback is required')
    issuer, callback = urlsplit(data.get('issuer', '')), urlsplit(uris[0])
    if (issuer.scheme != 'https' or not issuer.hostname or issuer.username is not None or
            issuer.password is not None or issuer.path not in {'', '/'} or issuer.query or issuer.fragment or
            callback.scheme != 'https' or not callback.hostname or callback.username is not None or
            callback.password is not None or callback.path != callback_path or callback.query or callback.fragment):
        raise ConfigurationError('Use HTTPS issuer and the exact configured callback')
    method = data.get('token_endpoint_auth_method')
    if (method not in {'none', 'client_secret_basic', 'client_secret_post'} or
            (method != 'none' and (not isinstance(data.get('client_secret'), str) or not data['client_secret'])) or
            (method == 'none' and data.get('client_secret') not in (None, '')) or
            (data.get('verification_purpose'), data.get('scope')) not in {
                ('age_verification', 'openid age_verification'), ('pid', 'openid profile')} or
            data.get('response_type') != 'code' or data.get('code_challenge_method') != 'S256' or
            not isinstance(data.get('client_id'), str) or not 1 <= len(data['client_id']) <= 100):
        raise ConfigurationError('Register a dedicated OIDC age or PID web client')
    return {**data, 'issuer':data['issuer'].rstrip('/'), 'redirect_uri':uris[0],
        'web_origin':callback.scheme + '://' + callback.netloc}


class WebAgeService(AgeService):
    def verification_url(self, view):
        return self.config['web_origin'] + '/mcp-demo/v/' + view


class HostedStore:
    def __init__(self, config, directory, oidc_factory=OIDCClient, clock=time.time):
        self.config, self.oidc_factory, self.clock = config, oidc_factory, clock
        directory = Path(directory)
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        if directory.stat().st_mode & 0o077:
            raise ConfigurationError('State directory must be private (0700)')
        key = directory / 'encryption.key'
        if not key.exists():
            fd, temporary = tempfile.mkstemp(dir=directory, prefix='.key-')
            try:
                with os.fdopen(fd, 'wb') as stream:
                    stream.write(Fernet.generate_key())
                try:
                    os.link(temporary, key)  # Publish a complete key atomically.
                except FileExistsError:
                    pass
            finally:
                os.unlink(temporary)
        if key.stat().st_mode & 0o077:
            raise ConfigurationError('State encryption key must be private')
        self.cipher = Fernet(key.read_bytes())
        self.database = directory / 'age.sqlite3'
        fd = os.open(self.database, os.O_WRONLY | os.O_CREAT, 0o600)
        os.close(fd)
        if self.database.stat().st_mode & 0o077:
            raise ConfigurationError('State database must be private')
        with self.connect() as db:
            db.execute('CREATE TABLE IF NOT EXISTS owners (owner TEXT PRIMARY KEY, payload TEXT NOT NULL, expires REAL NOT NULL)')

    def connect(self):
        return sqlite3.connect(self.database, timeout=55)

    def run(self, owner, operation, args):
        if not isinstance(owner, str) or not re.fullmatch(r'[A-Za-z0-9_-]{43}', owner):
            raise ServiceError('Invalid owner')
        failed = False
        with self.connect() as db:
            # One private demo database, bounded transactions. Never share browser state.
            db.execute('BEGIN IMMEDIATE')
            db.execute('DELETE FROM owners WHERE expires <= ?', (self.clock(),))
            stored = db.execute('SELECT payload FROM owners WHERE owner=?', (owner,)).fetchone()
            service = WebAgeService(self.config, self.oidc_factory(self.config), self.clock)
            if stored:
                state = json.loads(self.cipher.decrypt(stored[0].encode()))
                service.rows, service.starts = state['rows'], state['starts']
            service._purge()
            try:
                if operation == 'start_age_verification' and not args:
                    result = service.start()
                elif operation == 'get_verification_status' and set(args) == {'verification_id'}:
                    result = service.status(args['verification_id'])
                elif operation == 'authorize_browser' and set(args) in ({'view'}, {'view','language'}):
                    if args.get('language') in {'fr','en'}:
                        service.browser(args['view'])[1]['language'] = args['language']
                    result = {'authorization_url':service.authorize(args['view'], owner)}
                elif operation == 'complete_browser' and set(args) <= {'state', 'code', 'error', 'issuer'} and 'state' in args:
                    result = {'view':service.callback(args['state'], owner, args.get('code'), args.get('error'), args.get('issuer'))}
                elif operation == 'reset_browser' and not args:
                    # Preserve the local starts budget across a user reset.
                    service.rows = {}
                    result = {'status':'reset'}
                else:
                    raise ServiceError('Invalid operation')
            except ServiceError:
                failed = True
                result = None
            payload = self.cipher.encrypt(json.dumps({'rows':service.rows,'starts':service.starts}).encode()).decode()
            db.execute('INSERT OR REPLACE INTO owners VALUES (?,?,?)', (owner,payload,self.clock()+900))
        if failed:
            raise ServiceError('Verification unavailable or expired')
        return result
