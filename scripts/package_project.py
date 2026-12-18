#!/usr/bin/env python3
"""Make an uploadable source ZIP, including .github and excluding local tools."""
import hashlib
from pathlib import Path
import zipfile

ROOT = Path(__file__).resolve().parents[1]
FILES = ['.gitignore', 'README.md', 'PORTING.md', 'PROGRESS.md', 'VALIDATION.md', 'LICENSE']
FOLDERS = ['.github', 'config', 'scripts', 'tests', 'package/freshtomato-ui/files']


def package():
    paths = [ROOT / name for name in FILES]
    paths.append(ROOT / 'package/freshtomato-ui/Makefile')
    for folder in FOLDERS:
        paths.extend(path for path in (ROOT / folder).rglob('*') if path.is_file() and '__pycache__' not in path.parts and path.suffix != '.pyc')
    destination = ROOT / 'lede-freshtomato-github.zip'
    with zipfile.ZipFile(destination, 'w', compression=zipfile.ZIP_DEFLATED) as archive:
        for path in sorted(paths):
            archive.write(path, path.relative_to(ROOT).as_posix())
        # The upstream top-level file contains the complete standard GPLv3 text.
        # Include it alongside our adapter notice without altering GUI notices.
        license_path = ROOT / 'package/freshtomato-ui/upstream-license.md'
        if license_path.is_file():
            archive.writestr('COPYING-GPLv3.md', license_path.read_bytes())
    print(f'{destination.name}: {len(paths)} source files, {destination.stat().st_size} bytes')
    print('SHA256 ' + hashlib.sha256(destination.read_bytes()).hexdigest())


if __name__ == '__main__':
    package()
