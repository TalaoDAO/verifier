from zipfile import ZipFile
import build

def test_hosted_package_excludes_native_entrypoints_and_private_files(tmp_path):
    target = build.build_remote(tmp_path / 'remote.zip')
    with ZipFile(target) as archive:
        names = archive.namelist()
        assert 'eudi-wallet-age-mcp-remote/remote_server.py' in names
        assert 'eudi-wallet-age-mcp-remote/server.py' not in names
        assert not any(n.endswith('/manifest.json') or '/.claude-plugin/' in n for n in names)
        assert not any(n.endswith('/oauth.json') or n.endswith('/agent-client-secrets.json') for n in names)
