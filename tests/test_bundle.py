"""Distribution must exclude private files even if present beside the sources."""
import importlib.util
import json
from pathlib import Path
import shutil
import tomllib
from zipfile import ZipFile


def test_desktop_bundle_excludes_private_state_and_matches_runtime(tmp_path):
    root = Path(__file__).resolve().parents[1]
    spec = importlib.util.spec_from_file_location('mcp_bundle_build', root / 'build.py')
    builder = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(builder)
    copied = tmp_path / 'source'
    shutil.copytree(root, copied, ignore=shutil.ignore_patterns('releases', '__pycache__'))
    for name in ('private.json', 'age.sqlite3', 'encryption.key', '.env'):
        (copied / name).write_text('DO NOT DISTRIBUTE')
    builder.ROOT = copied
    first = builder.build_mcpb(tmp_path / 'first.mcpb')
    second = builder.build_mcpb(tmp_path / 'second.mcpb')
    assert first.read_bytes() == second.read_bytes()
    with ZipFile(first) as archive:
        names = set(archive.namelist())
        assert {'manifest.json', 'pyproject.toml', 'server.py', 'PUBLICATION.md'} <= names
        assert not any(name in names for name in ('private.json', 'age.sqlite3', 'encryption.key', '.env', 'web_worker.py', 'eudi_age_mcp/hosted.py'))
        assert all(b'DO NOT DISTRIBUTE' not in archive.read(name) for name in names)
        manifest = json.loads(archive.read('manifest.json'))
        project = tomllib.loads(archive.read('pyproject.toml').decode())
        assert manifest['version'] == project['project']['version']
        assert project['project']['dependencies'] == (root / 'requirements.txt').read_text().splitlines()
        assert manifest['server']['entry_point'] in names
        assert manifest['privacy_policies'] == [
            'https://wallet-connectors.com/privacy/?lang=en',
            'https://wallet-connectors.com/privacy/?lang=fr']
        assert 'https://wallet-connectors.com/terms/?lang=en' in manifest['long_description']
        assert manifest['user_config']['oidc_config']['type'] == 'file'
        assert '${user_config.oidc_config}' in manifest['server']['mcp_config']['args']
