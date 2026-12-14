"""Deterministic distributable; explicit file allowlist excludes private JSON/state."""
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

ROOT = Path(__file__).resolve().parent


def build(output):
    output = Path(output)
    output.parent.mkdir(parents=True, exist_ok=True)
    paths = [ROOT / name for name in ('server.py', 'web_worker.py', 'requirements.txt', 'config.example.json', 'README.md', 'INTEGRATIONS.md', 'PUBLICATION.md', 'REMOTE.md', 'GLAMA.md', 'manifest.json', 'pyproject.toml', 'LICENSE')]
    paths += [p for p in (ROOT / 'eudi_age_mcp').rglob('*')
              if p.is_file() and p.suffix in {'.py', '.html', '.js', '.css'} and '__pycache__' not in p.parts]
    with ZipFile(output, 'w', compression=ZIP_DEFLATED) as archive:
        for path in sorted(paths):
            info = ZipInfo('eudi-wallet-age-mcp/' + path.relative_to(ROOT).as_posix(), (2026, 10, 29, 0, 0, 0))
            info.compress_type = ZIP_DEFLATED
            info.external_attr = 0o100644 << 16
            archive.writestr(info, path.read_bytes())
    return output


def build_mcpb(output):
    """Native desktop bundle only; never include the private web adapter or state."""
    output = Path(output)
    output.parent.mkdir(parents=True, exist_ok=True)
    names = ['manifest.json', 'pyproject.toml', 'server.py', 'README.md',
             'INTEGRATIONS.md', 'PUBLICATION.md', 'REMOTE.md', 'GLAMA.md', 'LICENSE']
    paths = [ROOT / name for name in names]
    paths += [p for p in (ROOT / 'eudi_age_mcp').rglob('*')
              if p.is_file() and p.suffix in {'.py', '.html', '.js', '.css'}
              and '__pycache__' not in p.parts and p.name not in {'hosted.py', 'remote.py', 'oauth.py'}]
    with ZipFile(output, 'w', compression=ZIP_DEFLATED) as archive:
        for path in sorted(paths):
            info = ZipInfo(path.relative_to(ROOT).as_posix(), (2026, 11, 6, 0, 0, 0))
            info.compress_type = ZIP_DEFLATED
            info.external_attr = 0o100644 << 16
            archive.writestr(info, path.read_bytes())
    return output


def build_remote(output):
    """Independent remote service sources, with configuration examples only."""
    output = Path(output)
    output.parent.mkdir(parents=True, exist_ok=True)
    names = ['remote_server.py', 'oauth_server.py', 'requirements-oauth.txt', 'requirements.txt', 'requirements-remote.txt',
             'remote.example.json', 'REMOTE.md', 'CONNECTOR_GUIDE.md', 'README.md', 'INTEGRATIONS.md', 'PUBLICATION.md', 'GLAMA.md', 'LICENSE']
    paths = [ROOT / name for name in names]
    paths += [p for p in (ROOT / 'eudi_age_mcp').rglob('*')
              if p.is_file() and p.suffix in {'.py', '.html', '.js', '.css'}
              and '__pycache__' not in p.parts]
    paths += [ROOT / name for name in ('deploy/AWS_REMOTE_MCP.md', 'deploy/AWS_REMOTE_COMMANDS.md', 'scripts/prepare_remote_aws.py', 'scripts/check_remote_public.py',
              'deploy/aws/wallet-connectors-mcp@.service', 'deploy/aws/wallet-connectors-oauth.service', 'deploy/aws/mcp.http.conf',
              'deploy/aws/mcp.https.conf', 'deploy/aws/oauth-clients.example.json')]
    with ZipFile(output, 'w', compression=ZIP_DEFLATED) as archive:
        for path in sorted(paths):
            info = ZipInfo('eudi-wallet-age-mcp-remote/' + path.relative_to(ROOT).as_posix(),
                           (2026, 11, 6, 0, 0, 0))
            info.compress_type = ZIP_DEFLATED
            info.external_attr = 0o100644 << 16
            archive.writestr(info, path.read_bytes())
    return output


if __name__ == '__main__':
    # Native 0.2.0 archives are published and immutable. Build only the new remote service.
    print(build_remote(ROOT / 'releases' / 'eudi-wallet-age-mcp-remote-0.3.1.zip'))
