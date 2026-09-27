#!/usr/bin/env python3
"""Build/check a Zenodo ZIP from the prepared working tree, without publishing.

The internal inventory identifies the base commit, local changes and every
payload's SHA-256. A SHA-256 sidecar identifies the ZIP itself. Ignored local
binaries, caches, manuscript files and .git are not packaged.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import pathlib
import re
import subprocess
import sys
import zipfile

BASE = pathlib.Path(__file__).resolve().parent.parent
ROOT_FILES = {'.gitignore', '.zenodo.json', 'CITATION.cff', 'LICENSE', 'requirements-analysis.txt'}
ROOT_DIRS = {'.github', 'docs', 'bench', 'data', 'literature', 'model', 'operator', 'results', 'scripts'}
CHECKS = [
    ['scripts/verify_traceability.py'],
    ['scripts/validate_final_campaign.py'],
    ['scripts/summarize_trg_v4_final.py', '--check'],
    ['scripts/validate_termination_campaign.py'],
    ['scripts/phase10/analyze_termination_campaign.py', '--check'],
]


def digest_stream(stream):
    digest = hashlib.sha256()
    for chunk in iter(lambda: stream.read(1024 * 1024), b''):
        digest.update(chunk)
    return digest.hexdigest()


def verify_archive(path):
    with zipfile.ZipFile(path) as archive:
        names = archive.namelist()
        if len(names) != len(set(names)):
            raise ValueError('duplicate ZIP members')
        index_names = [n for n in names if n.count('/') == 1 and n.endswith('/ARCHIVE_CONTENTS.json')]
        if len(index_names) != 1:
            raise ValueError('missing unique archive inventory')
        index_name = index_names[0]
        prefix = index_name.rsplit('/', 1)[0] + '/'
        inventory = json.loads(archive.read(index_name))
        expected_names = {prefix + entry['path'] for entry in inventory['files']} | {index_name}
        if set(names) != expected_names:
            raise ValueError('archive payload differs from inventory')
        for entry in inventory['files']:
            relative = pathlib.PurePosixPath(entry['path'])
            if relative.is_absolute() or '..' in relative.parts:
                raise ValueError('unsafe archive path')
            if relative.parts[0] == 'paper' or relative.suffix.lower() in {'.tex', '.bib'}:
                raise ValueError('manuscript material is outside the experiment archive scope')
            name = prefix + entry['path']
            if archive.getinfo(name).file_size != entry['size_bytes']:
                raise ValueError('size mismatch: ' + name)
            with archive.open(name) as stream:
                if digest_stream(stream) != entry['sha256']:
                    raise ValueError('hash mismatch: ' + name)
    with path.open('rb') as stream:
        digest = digest_stream(stream)
    sidecar = path.with_suffix(path.suffix + '.sha256')
    if not sidecar.exists() or sidecar.read_text().split()[0] != digest:
        raise ValueError('missing/mismatched archive SHA-256 sidecar')
    print(f'PASS: {len(inventory["files"])} archived files and ZIP SHA-256 verified', flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--verify', type=pathlib.Path, help='verify an existing ZIP and its sidecar')
    args = parser.parse_args()
    if args.verify:
        verify_archive(args.verify)
        return 0
    for check in CHECKS:
        subprocess.run([sys.executable, '-B', *check], cwd=BASE, check=True)
    metadata = json.loads((BASE / '.zenodo.json').read_text())
    version = metadata['version']
    if not re.fullmatch(r'\d+\.\d+\.\d+', version):
        raise ValueError('invalid release version')
    candidates = subprocess.check_output(['git', 'ls-files', '-z', '--cached', '--others', '--exclude-standard'], cwd=BASE).decode().split('\0')
    files = []
    for name in sorted(set(filter(None, candidates))):
        rel = pathlib.PurePosixPath(name)
        if rel.parts[0] == 'paper' or rel.suffix.lower() in {'.tex', '.bib'}:
            raise ValueError('manuscript material is outside the experiment archive scope: ' + name)
        allowed = (len(rel.parts) == 1 and (name in ROOT_FILES or name.endswith('.md'))) or rel.parts[0] in ROOT_DIRS
        if not allowed:
            raise ValueError('unexpected release file; review explicitly: ' + name)
        path = BASE / name
        if path.is_symlink() or not path.is_file():
            raise ValueError('missing or unsupported release file: ' + name)
        files.append(name)
    outdir = BASE / 'dist'
    outdir.mkdir(exist_ok=True)
    prefix = f'trust-revocation-gap-{version}'
    destination = outdir / f'{prefix}.zip'
    temporary = destination.with_suffix('.zip.tmp')
    date = tuple(map(int, metadata['publication_date'].split('-'))) + (0, 0, 0)
    inventory = {
        'version': version,
        'base_git_commit': subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=BASE, text=True).strip(),
        'source': 'experimental code and data snapshot; no manuscript included',
        'git_status_at_packaging': subprocess.check_output(['git', 'status', '--porcelain'], cwd=BASE, text=True).splitlines(),
        'files': [],
    }
    print(f'Packing {len(files)} files into {destination.name} ...', flush=True)
    with zipfile.ZipFile(temporary, 'w', compression=zipfile.ZIP_DEFLATED, compresslevel=6) as archive:
        for number, name in enumerate(files, 1):
            path = BASE / name
            data = path.read_bytes()
            entry = zipfile.ZipInfo(prefix + '/' + name, date_time=date)
            entry.compress_type = zipfile.ZIP_DEFLATED
            entry.external_attr = (0o100644 << 16)
            archive.writestr(entry, data)
            inventory['files'].append({'path': name, 'size_bytes': len(data), 'sha256': hashlib.sha256(data).hexdigest()})
            if number % 500 == 0:
                print(f'  {number}/{len(files)} files', flush=True)
        entry = zipfile.ZipInfo(prefix + '/ARCHIVE_CONTENTS.json', date_time=date)
        entry.compress_type = zipfile.ZIP_DEFLATED
        entry.external_attr = 0o100644 << 16
        archive.writestr(entry, json.dumps(inventory, indent=2) + '\n')
    temporary.replace(destination)
    with destination.open('rb') as stream:
        digest = digest_stream(stream)
    destination.with_suffix('.zip.sha256').write_text(f'{digest}  {destination.name}\n')
    verify_archive(destination)
    print(f'Archive: {destination}\nSize: {destination.stat().st_size / 1024**2:.1f} MiB')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
