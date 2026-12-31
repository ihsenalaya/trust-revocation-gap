"""Generate the one-run, namespaced Kubernetes command and read its receipt."""
import base64
import hashlib
import io
import json
from pathlib import Path
import re
import sys
import tarfile


def script(out):
    old = (Path(__file__).resolve().parents[1] / "revoke33" / "run.sh").read_text()
    permission = '(rule("networking.k8s.io";"networkpolicies";["get"])+{resourceNames:["trustgap-quarantine-"+env.run]})'
    if old.count(permission) != 1:
        raise ValueError("unexpected launcher")
    new = old.replace(permission, permission.replace('["get"]', '["get","delete"]'))
    with (out / 'run.sh').open('xb') as f:
        f.write(new.encode())


def capture(p):
    data = (p/'cmd.log').read_bytes().replace(b'\r', b'')
    header, archive = data.split(b'ARCHIVE\n')
    body, tail = archive.split(b'\nEND')
    if tail.strip() or not re.fullmatch('trg32-rx-[ab]38[1-9][a-z]', p.name):
        raise ValueError("incomplete or unexpected run")
    raw = base64.b64decode(b''.join(body.split()), validate=True)
    with (p/'log.tar').open('xb') as f:
        f.write(raw)
    with tarfile.open(fileobj=io.BytesIO(raw)) as tf:
        for member in tf:
            if member.isdir() and member.name in (".","./"):
                continue
            if not member.isfile() or not re.fullmatch(r'(?:\./)?[a-z][a-z0-9.\-]*', member.name):
                raise ValueError('bad member')
            with (p/Path(member.name).name).open('xb') as f:
                f.write(tf.extractfile(member).read())
    records = []
    for source in ('trg31-controls','trg31-system','channel'):
        f = p/(source+'.json')
        if not f.exists() or not f.stat().st_size:
            continue
        for row in json.loads(f.read_bytes()):
            if row['ns'] not in ('trg31-controls','trg31-system') or p.name not in row['name'] or not row['uid']:
                raise ValueError('ownership')
            records.append({k:row[k] for k in ('kind','name','uid','ns')})
    (p/'refs.json').write_text(json.dumps(records))
    (p/'names.txt').write_bytes(p.name.encode()+b'\n')
    print(p.name, 'code', (p/'code').read_text().strip(), len(raw), hashlib.sha256(raw).hexdigest())
    for name in ('agent','controller','inspect','client','target','witness'):
        f = p/(name+'.log')
        if f.is_file():
            print(name, f.stat().st_size, [json.loads(x).get('k') for x in f.read_bytes().splitlines() if x.startswith(b'{"')][-5:])


if __name__ == '__main__':
    {'script':script, 'capture':capture}[sys.argv[1]](Path(sys.argv[2]))
