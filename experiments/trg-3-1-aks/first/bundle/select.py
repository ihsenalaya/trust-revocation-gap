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
# Kubernetes checks service account existence during the Pod dry-run.
# Split only delivery, before the workload is applied. Retain every original byte.
docs=(root/'first/objects.yaml').read_bytes().split(b'\n---\n')
objects=list(map(json.loads,docs))
assert [o['kind'] for o in objects[:2]]==['ServiceAccount']*2
assert [o['metadata']['name'] for o in objects[:2]]==['q1-collector','q1-producer']
assert all(o['metadata']['namespace']=='trg-q1' for o in objects)
assert not any(o['kind']=='ServiceAccount' for o in objects[2:])
assert [o['kind'] for o in objects].count('Pod')==4
accounts=root/'accounts'
accounts.mkdir()
first=b'\n---\n'.join(docs[:2])
rest=b'\n---\n'.join(docs[2:])
(accounts/'identities.yaml').write_bytes(first+b'\n')
(accounts/'kustomization.yaml').write_text(json.dumps(dict(apiVersion="kustomize.config.k8s.io/v1beta1",
    kind="Kustomization",namespace="trg-q1",resources=["identities.yaml"])))
(root/'first/objects.yaml').write_bytes(rest)
assembled=(accounts/'identities.yaml').read_bytes()+b'---\n'+(root/'first/objects.yaml').read_bytes()
assert hashlib.sha256(assembled).hexdigest()==entries['first/objects.yaml']
print("Q1_BUNDLE",json.dumps(dict(files=len(entries),bytes=size,identities=2,remaining=len(docs)-2,rejoined_sha256=hashlib.sha256(assembled).hexdigest(),
      index=hashlib.sha256(Path('first/bundle/input.sha256').read_bytes()).hexdigest()),sort_keys=True))
