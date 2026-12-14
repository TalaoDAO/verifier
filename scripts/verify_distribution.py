"""Validate the public distribution without network or private configuration."""
import hashlib
import json
from pathlib import Path
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[1]
VERSION = '0.2.0'
server = json.loads((ROOT / 'server.json').read_text())
assert server['name'] == 'io.github.TalaoDAO/wallet-connectors-mcp'
assert server['version'] == VERSION and len(server['description']) <= 100
assert server['repository']['url'] == 'https://github.com/TalaoDAO/verifier'
assert not server.get('remotes'), 'Do not advertise an undeployed remote endpoint'
package, = server['packages']
assert package['registryType'] == 'mcpb' and package['transport'] == {'type': 'stdio'}
assert 'registryBaseUrl' not in package, 'MCPB requires a full identifier URL, not registryBaseUrl'
assert package['identifier'] == (
    'https://github.com/TalaoDAO/verifier/releases/download/mcp-v0.2.0/'
    'eudi-wallet-age-mcp-0.2.0.mcpb')
bundle = ROOT / 'releases' / 'eudi-wallet-age-mcp-0.2.0.mcpb'
assert hashlib.sha256(bundle.read_bytes()).hexdigest() == package['fileSha256']
for artifact in sorted(p for p in (ROOT / 'releases').iterdir() if p.suffix in {'.zip', '.mcpb'}):
    with ZipFile(artifact) as archive:
        assert archive.testzip() is None
        for name in archive.namelist():
            path = Path(name)
            assert not path.is_absolute() and '..' not in path.parts
            assert not set(path.parts) & {'.git', '.venv', '__pycache__', '.local'}
            assert path.name not in {'keys.json', 'client.json', 'private.json', 'secrets.json',
                                     'encryption.key', 'age.sqlite3', '.env', 'verifier-profile.json',
                                     'oauth.json', 'remote.json', 'bridge-client.json', 'agent-client-secrets.json'}
            assert path.suffix not in {'.pem', '.sqlite3'}
        if artifact.suffix == '.mcpb':
            manifest = json.loads(archive.read('manifest.json'))
            assert manifest['version'] == VERSION
            assert manifest['compatibility']['platforms'] == ['darwin']
            assert manifest['server']['entry_point'] in archive.namelist()
            assert manifest['privacy_policies']
    print(artifact.name, 'OK')
print('Registry metadata, bundle hash and distribution allowlist OK')

remote = ROOT / 'releases' / 'eudi-wallet-age-mcp-remote-0.3.1.zip'
with ZipFile(remote) as archive:
    prefix = 'eudi-wallet-age-mcp-remote/'
    for name in ('oauth_server.py', 'eudi_age_mcp/oauth.py', 'requirements-oauth.txt',
                 'deploy/AWS_REMOTE_COMMANDS.md', 'deploy/AWS_REMOTE_MCP.md',
                 'scripts/prepare_remote_aws.py', 'scripts/check_remote_public.py'):
        assert prefix + name in archive.namelist(), 'Missing remote deployment source'
    for name in archive.namelist():
        assert name.startswith(prefix)
        source = ROOT / name.removeprefix(prefix)
        assert source.is_file() and source.read_bytes() == archive.read(name), 'Stale remote 0.3.1 package; rebuild before committing'
print('Remote 0.3.1 deployment package matches reviewed sources; native registry stays 0.2.0')
