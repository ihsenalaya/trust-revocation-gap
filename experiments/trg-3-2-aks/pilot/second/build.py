"""Generate three disposable ACR contexts offline. No source tree edits."""
from hashlib import sha256
from pathlib import Path
import argparse
import os
import sys

HERE = Path(__file__).resolve().parent
ORIG = {
    'control': ('acr-pilot32-v2/control', 'db6fd00ccf92aeb8143a34f3e1b569047a7ff6decc2612cfcb87a2dc4e8e9d3f'),
    'agent': ('acr-ag32renewal', '8cfce27e43b9a13c7a3bee8e96132988b5ce69d61bef5e8b3de8750861487706'),
    'observer': ('acr-probe32-01', '1304f706a11bb7481edd2f5005986c9db171eda25c12cd0cc33d42fcbb99fea4'),
}
NAMES = (b'trg31-anchor', b'trg31-decision', b'trg31-probes')


def need(ok):
    if not ok:
        raise ValueError('unexpected second-node overlay input')


def sha(b):
    return sha256(b).hexdigest()


def sums(files):
    return ''.join(f'{sha(b)}  {k}\n' for k,b in sorted(files.items())).encode()


def once(b, a, z):
    need(b.count(a) == 1)
    return b.replace(a, z)


def project(role, sources):
    need(sha(sums(sources)) == ORIG[role][1])
    out = dict(sources)
    if role == 'observer':
        old = sources['observer.py']
        new = once(old, b'trg31-decision', b'trg31-decision-b')
        out['observer.py'] = new
        out['Dockerfile'] = once(out['Dockerfile'], sha(old).encode(), sha(new).encode())
        return out
    name = 'src/trg-3-2-aks/pilot/second.py'
    need(name not in sources)
    out[name] = Path(__file__).read_bytes().replace(b'\r\n', b'\n')
    if role == 'control':
        match = b'python3 -I -B "$here/../pilot/overlay.py" guard'
        after = match + b'\\npython3 -I -B "$here/../pilot/second.py" control'
    else:
        match = b'  python3 -I -B "$lab/pilot/renewal2/renewal.py" stage'
        after = match + b'\n  python3 -I -B "$lab/pilot/second.py" agent'
    out['compile.sh'] = once(out['compile.sh'], match, after)
    out['SHA256SUMS'] = sums({k:v for k,v in out.items() if k not in ('Dockerfile','SHA256SUMS')})
    return out


def revise(role, files):
    allowed = {
        'control': {'internal/controller/trg31.go', 'cmd/trg32/guard.go', 'cmd/trg32/guard_test.go'},
        'agent': {'api.go', 'agent_test.go', 'agent32_test.go', 'pilot32renew.go', 'pilot32renew_test.go'},
    }[role]
    matches = {k for k,v in files.items() if any(n in v for n in NAMES)}
    need(matches == allowed)
    changes = {}
    for k in sorted(matches):
        b = files[k]
        for n in NAMES:
            need(n+b'-b' not in b)
            b = b.replace(n, n+b'-b')
        changes[k] = b
    return changes


def stage(role):
    # This entry point exists only as second.py in a disposable build.
    need(Path(__file__).name == 'second.py')
    if role == 'control':
        need(Path('.private-stage').is_file())
        paths = [*Path('internal/controller').glob('*.go'), *Path('cmd/trg32').glob('*.go')]
    else:
        need(Path('pilot32renew.go').is_file() and Path('guard.c').is_file())
        paths = list(Path('.').glob('*.go'))
    need(all(p.is_file() and not p.is_symlink() for p in paths))
    for k,v in revise(role, {p.as_posix():p.read_bytes() for p in paths}).items():
        Path(k).write_bytes(v)


def contexts(root):
    for role, (folder,_) in ORIG.items():
        d = root/folder
        need(d.is_dir() and not d.is_symlink())
        rows = {}
        for path in d.rglob('*'):
            need(not path.is_symlink() and (path.is_dir() or path.is_file()))
            if path.is_file():
                rows[path.relative_to(d).as_posix()] = path.read_bytes()
        yield role, project(role, rows)


def main():
    if len(sys.argv)==2 and sys.argv[1] in ('control','agent'):
        stage(sys.argv[1])
        return
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--root',type=Path,required=True)
    p.add_argument('--out',type=Path)
    args=p.parse_args()
    all_files=dict(contexts(args.root))
    if args.out:
        args.out.mkdir(mode=0o700,parents=False,exist_ok=False)
    for name,rows in all_files.items():
        if args.out:
            for k,b in rows.items():
                target=args.out/name/k
                target.parent.mkdir(parents=True,exist_ok=True)
                with target.open('xb') as f:
                    f.write(b)
        print(name,sha(sums(rows)))


if __name__ == '__main__':
    os.umask(0o077)
    main()
