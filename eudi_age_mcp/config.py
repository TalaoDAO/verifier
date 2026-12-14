"""Read the configuration JSON downloaded from the bridge registration form."""
import json
import stat
from pathlib import Path
from urllib.parse import urlsplit


class ConfigurationError(ValueError):
    pass


def load(path):
    path = Path(path)
    if not stat.S_ISREG(path.stat().st_mode) or path.stat().st_mode & 0o077:
        raise ConfigurationError('Private configuration must be a regular file with permissions 0600')
    data = json.loads(path.read_text())
    if not isinstance(data, dict):
        raise ConfigurationError('Invalid bridge configuration')
    # Bridge exports use 'identity'; keep 'pid' as the internal purpose name.
    if data.get('verification_purpose') == 'identity':
        data['verification_purpose'] = 'pid'
    issuer = data.get('issuer', '')
    url = urlsplit(issuer)
    if (url.scheme != 'https' or not url.hostname or url.username is not None or url.password is not None
            or url.path not in {'', '/'} or url.query or url.fragment):
        raise ConfigurationError('An HTTPS bridge issuer origin is required')
    if ((data.get('verification_purpose'), data.get('scope')) not in {
                ('age_verification', 'openid age_verification'), ('pid', 'openid profile')} or data.get('response_type') != 'code' or
            data.get('code_challenge_method') != 'S256' or data.get('token_endpoint_auth_method') != 'none' or
            data.get('client_secret') not in (None, '')):
        raise ConfigurationError('Register a public MCP age or PID client with PKCE S256')
    identifier = data.get('client_id')
    if not isinstance(identifier, str) or not identifier or len(identifier) > 100 or any(c.isspace() for c in identifier):
        raise ConfigurationError('Invalid Client ID')
    uris = data.get('redirect_uris')
    if not isinstance(uris, list) or len(uris) != 1 or not isinstance(uris[0], str):
        raise ConfigurationError('One exact loopback callback is required')
    callback = urlsplit(uris[0])
    port = callback.port
    if (callback.scheme != 'http' or callback.hostname != '127.0.0.1' or callback.username is not None or
            callback.password is not None or not port or not 1024 <= port <= 65535 or
            uris[0] != f'http://127.0.0.1:{port}/callback'):
        raise ConfigurationError('Use http://127.0.0.1:PORT/callback with the registered fixed port')
    # Ignore untrusted convenience endpoints in the downloaded JSON: discover from issuer.
    return {**data, 'issuer': issuer.rstrip('/'), 'redirect_uri': uris[0], 'browser_port': port}
