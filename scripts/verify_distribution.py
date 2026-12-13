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
for artifact in sorted((ROOT / 'releases').glob('*0.2.0*')):
    with ZipFile(artifact) as archive:
        assert archive.testzip() is None
        for name in archive.namelist():
            path = Path(name)
            assert not path.is_absolute() and '..' not in path.parts
            assert not set(path.parts) & {'.git', '.venv', '__pycache__', '.local'}
            assert path.name not in {'keys.json', 'client.json', 'private.json', 'secrets.json',
                                     'encryption.key', 'age.sqlite3', '.env', 'verifier-profile.json'}
            assert path.suffix not in {'.pem', '.sqlite3'}
        if artifact.suffix == '.mcpb':
            manifest = json.loads(archive.read('manifest.json'))
            assert manifest['version'] == VERSION
            assert manifest['compatibility']['platforms'] == ['darwin']
            assert manifest['server']['entry_point'] in archive.namelist()
            assert manifest['privacy_policies']
    print(artifact.name, 'OK')
print('Registry metadata, bundle hash and distribution allowlist OK')
