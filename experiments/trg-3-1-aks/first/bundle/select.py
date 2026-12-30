"""Assemble only the pinned Q1 inputs and two ConfigMaps inside ACR Tasks."""
from pathlib import Path
import hashlib, json
root=Path('/release/experiments/trg-3-1-aks')
entries={}
size=0
for row in Path('first/bundle/input.sha256').read_text().splitlines():
    expected,name=row.split('  ')
    src=Path(name)
    if src.is_absolute() or '..' in src.parts or src.is_symlink() or name in entries:
        raise ValueError('path')
    raw=src.read_bytes()
    if hashlib.sha256(raw).hexdigest()!=expected:
        raise ValueError(name)
    size+=len(raw)
    dst=root/src
    dst.parent.mkdir(exist_ok=True,parents=True)
    dst.write_bytes(raw)
    entries[name]=expected
if len(entries)!=12 or size>=200000:raise ValueError('set')
print("Q1_BUNDLE",json.dumps(dict(files=len(entries),bytes=size,
      index=hashlib.sha256(Path('first/bundle/input.sha256').read_bytes()).hexdigest()),sort_keys=True))
