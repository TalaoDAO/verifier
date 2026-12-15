"""Validate the hosted-only source distribution without private configuration."""
from pathlib import Path
from zipfile import ZipFile
ROOT = Path(__file__).resolve().parents[1]
remote = ROOT / 'releases/eudi-wallet-age-mcp-remote-0.3.4.zip'
with ZipFile(remote) as archive:
    assert archive.testzip() is None
    prefix = 'eudi-wallet-age-mcp-remote/'
    for name in archive.namelist():
        path = Path(name)
        assert name.startswith(prefix) and '..' not in path.parts
        assert not set(path.parts) & {'.git', '.venv', '__pycache__', '.local'}
        assert path.name not in {'oauth.json','remote.json','bridge-client.json','agent-client-secrets.json'}
        assert path.suffix not in {'.pem','.sqlite3'}
        source = ROOT / name.removeprefix(prefix)
        assert source.is_file() and source.read_bytes() == archive.read(name)
    assert prefix + 'remote_server.py' in archive.namelist()
    assert prefix + 'oauth_server.py' in archive.namelist()
    assert prefix + 'server.py' not in archive.namelist()
assert not (ROOT / 'manifest.json').exists()
assert not (ROOT / '.claude-plugin').exists()
print('Hosted-only 0.3.4 source distribution OK')
