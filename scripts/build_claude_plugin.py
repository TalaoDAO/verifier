"""Refresh only allowlisted public native runtime files in the Claude plugin."""
from pathlib import Path
import shutil
import argparse
from zipfile import ZipFile, ZipInfo, ZIP_DEFLATED

ROOT = Path(__file__).resolve().parents[1]
TARGET = ROOT / 'plugins' / 'wallet-connectors'
TARGET.mkdir(parents=True, exist_ok=True)
paths = [Path('server.py'), Path('LICENSE')]
paths += [p.relative_to(ROOT) for p in (ROOT / 'eudi_age_mcp').rglob('*')
          if p.is_file() and p.suffix in {'.py', '.html', '.js', '.css'}
          and '__pycache__' not in p.parts and p.name not in {'hosted.py', 'remote.py'}]
for rel in paths:
    destination = TARGET / rel
    destination.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(ROOT / rel, destination)
print('Claude local runtime refreshed:', len(paths), 'allowlisted files')

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--output', type=Path, help='Optional standalone plugin ZIP outside the plugin folder')
args = parser.parse_args()
if args.output:
    output = args.output.resolve()
    if output.is_relative_to(TARGET.resolve()):
        raise SystemExit('Write the ZIP outside the plugin folder')
    included = [Path('.claude-plugin/plugin.json'), Path('.mcp.json'), Path('README.md'),
                Path('LICENSE'), Path('pyproject.toml'), Path('uv.lock'), Path('assets/mcp.svg'),
                Path('skills/verify-eudi-wallet/SKILL.md'), *paths]
    output.parent.mkdir(parents=True, exist_ok=True)
    with ZipFile(output, 'w', compression=ZIP_DEFLATED) as archive:
        for rel in sorted(set(included)):
            info = ZipInfo(rel.as_posix(), (2026, 12, 13, 0, 0, 0))
            info.compress_type = ZIP_DEFLATED
            info.external_attr = 0o100644 << 16
            archive.writestr(info, (TARGET / rel).read_bytes())
    print(output)
