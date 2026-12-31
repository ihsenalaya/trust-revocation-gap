"""Use the public reader from the previously sealed C11/C13 comparison."""
from pathlib import Path
import hashlib, sys, types

HERE = Path(__file__).resolve().parent
PILOT = HERE.parents[1]
src = PILOT / 'retry12/compare13.py'
raw = src.read_bytes().replace(b'\r\n', b'\n')
if hashlib.sha256(raw).hexdigest() != 'f79e6519bfa0178f4b4659f4c64e9e1213540a8f75ec5be867ce866a8fe565fe':
    raise ValueError('comparison source drift')
legacy = types.ModuleType('legacy13')
legacy.__file__ = str(src)
exec(compile(raw, 'pinned comparison', 'exec'), vars(legacy))
detail, _, _ = legacy.modules()
c = legacy.c
c.NODE.update({14: 'A', 15: 'B'})
FLOWS, EPS, NS, STEP = c.FLOWS, c.EPS, c.NS, c.STEP
need, sha, tab, emit = c.need, c.digest, c.tab, c.encode
PAIRS = {'A': (11, 14), 'B': (13, 15)}
PINS = {
    11: ('fd1538bf4ce172d1f54e929fe9612542bbfb6c0b965c2deaf2d75644163a01dd',
         '0da9689f636097e8fad44d8ea3860879d08ff7dce43fe57d74dc65b3eccc9ea6'),
    13: ('60cf462bec5e7edbe809586510d99ff3b9b268b48b52ca72cfc0b2bef8cc0ef3',
         'd85a4ce43dccaee3d648ba59be32e8b74db3dd1b5138cc4e0f5e76719eec62f6')}


def readset(root, pin=None):
    need(root.is_dir() and not root.is_symlink() and all(
        v.is_file() and not v.is_symlink() and v.stat().st_size <= 1024**2 for v in root.iterdir()), 'wrong directory')
    rows = {k.name: k.read_bytes() for k in root.iterdir() if k.name != 'SHA256SUMS'}
    inventory = c.manifest(rows)
    need((root/'SHA256SUMS').read_bytes() == inventory and
         (pin is None or sha(inventory) == pin), 'manifest or pin mismatch')
    return rows


def reference(n):
    base = legacy.branch(n)
    main, extra = [readset(base/f'{label}{n}', expected)
                   for label, expected in zip(('C', 'D'), PINS[n], strict=True)]
    if n == 13:
        need(tab(main.pop('interruption.csv')) == [legacy.incident()], 'C12 interruption')
    detail.validate(c.validate(n, main), extra)
    return main, extra


def timing(t):
    return 'indét.' if t is None else f'{t/1e6:.3f}'.replace('.', ',')


def percentage(n, total):
    return 'indét.' if not total else f'{100*n/total:.3f}'.replace('.', ',')
