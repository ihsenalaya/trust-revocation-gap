"""Build-time overlay only. Four new contexts from the exact C08 and C09 pilot sources."""
import argparse
import hashlib
import os
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
PARENTS = {
    'A/control': ('acr-pilot32-v2/control','db6fd00ccf92aeb8143a34f3e1b569047a7ff6decc2612cfcb87a2dc4e8e9d3f'),
    'A/agent': ('acr-ag32renewal','8cfce27e43b9a13c7a3bee8e96132988b5ce69d61bef5e8b3de8750861487706'),
    'B/control': ('acr-second/control','0a34ffbd56cb3a7464c63236a253fad02a05d5315f402ee4bf97e11330024da3'),
    'B/agent': ('acr-second/agent','3cf0588f06b573fd60a33bd00c63ef0a144cd1ca89d7ffb98765b8be1a333efe'),
}


def need(test, why):
    if not test:
        raise ValueError(why)


def replace(text, old, updated):
    need(text.count(old) == 1, 'source drift in '+str(old)[:45])
    return text.replace(old,updated)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def sums(files):
    return ''.join(f'{sha(v)}  {k}\n' for k,v in sorted(files.items())).encode('ascii')


def names(kind):
    prefix = 'controller' if kind=='control' else 'agent'
    return ('renewal3.py',prefix+'3.go',prefix+'3_test.go')


def inputs(folder, pin):
    need(folder.is_dir() and not folder.is_symlink(),'context missing')
    rows = {}
    for p in folder.rglob('*'):
        need(not p.is_symlink() and (p.is_dir() or p.is_file()),'unexpected context entry')
        if p.is_file():
            rows[p.relative_to(folder).as_posix()]=p.read_bytes()
    need(sha(sums(rows)) == pin,'parent digest')
    return rows


def build(root,dest):
    need(not dest.exists() and not dest.is_symlink(),'destination exists')
    contexts={}
    for name,(path,pin) in PARENTS.items():
        kind=name.split('/')[1]
        files=inputs(root/path,pin)
        for k in names(kind):
            target='src/trg-3-2-aks/pilot/renewal3/'+k
            need(target not in files and not (HERE/k).is_symlink(),'overlay collision')
            files[target]=(HERE/k).read_bytes().replace(b'\r\n',b'\n')
        recipe=files['compile.sh'].decode()
        if kind=='control':
            last = ('second.py" control' if name.startswith('B/') else 'overlay.py" guard')
            needle = last + "'),"
            recipe=replace(recipe,needle,last+r'''\npython3 -I -B "$here/../pilot/renewal3/renewal3.py" control'),''')
        else:
            needle='  "$CLANG" --version'
            recipe=replace(recipe,needle,'''  python3 -I -B "$lab/pilot/renewal3/renewal3.py" agent
  gofmt -w main.go pilot32renew*.go
'''+needle)
        files['compile.sh']=recipe.encode()
        files['SHA256SUMS']=sums({k:v for k,v in files.items() if k not in ('Dockerfile','SHA256SUMS')})
        contexts[name]=files
    dest.mkdir(mode=0o700,parents=True,exist_ok=False)
    for name,files in contexts.items():
        for k,v in files.items():
            f=dest/name/k
            f.parent.mkdir(parents=True,exist_ok=True)
            with f.open('xb') as h:
                h.write(v)
        pin=sha(sums(files))
        inputs(dest/name,pin)
        print(name,pin)


def install(kind,folder):
    for name in names(kind)[1:]:
        dst=folder/('pilot32renew3'+('_test' if name.endswith('_test.go') else '')+'.go')
        data=(HERE/name).read_bytes()
        if kind=='agent' and b'configmaps/trg31-decision-b"' in Path('api.go').read_bytes():
            for token in (b'trg31-decision',b'trg31-anchor'):
                data=data.replace(token,token+b'-b')
        with dst.open('xb') as out:
            out.write(data)


def control():
    need(Path('.private-stage').is_file(), 'disposable module required')
    p=Path('internal/controller/trg31.go')
    s=p.read_text()
    s=replace(s,'case <-time.After(delay):','case <-time.After(slotDelay32(c.backend, err, delay, time.Now())):')
    s=replace(s,'if err=c.commit32(ctx,&f);err!=nil{return err}',
          '''coherent := sourceErr==nil && !rebound && c.continuous32(&f,c.clock())
        if err=c.commit32(ctx,&f);err!=nil{return err}''')
    s=replace(s,'if !reflect.DeepEqual(f.public.Data, x.data("applied")) {',
        '''if !(coherent && f.before.Expires.After(c.clock().Add(5*time.Millisecond))) && !reflect.DeepEqual(f.public.Data, x.data("applied")) {''')
    install('control',p.parent)
    p.write_text(s)


def agent():
    need(Path('pilot32renew.go').is_file() and Path('guard.c').is_file(),'agent stage')
    p=Path('main.go')
    s=p.read_text()
    s=replace(s,'''due32 := time.Now().Add(time.Second)
	tick := time.NewTicker(time.Second)''','''due32 := firstSlot32(time.Now())
	tick := time.NewTimer(time.Until(due32))''')
    s=replace(s,'''case t := <-tick.C:
			due32 = t.Add(time.Second)''','''case <-tick.C:
            now32 := time.Now()
            due32 = advanceSlot32(due32,now32)
            tick.Reset(time.Until(due32))''')
    r=Path('pilot32renew.go')
    text=r.read_text()
    text=replace(text,'type retryGate32 struct {','type retryGate32 struct {\n    ahead [32]byte')
    text=replace(text,'type readTrace32 struct {','type readTrace32 struct {\n    authenticated string\n    priorProof [32]byte')
    text=replace(text,'Stage: "first", Start: mono()', 'priorProof:l.Proof, Stage: "first", Start: mono()')
    text=replace(text,'d.gate.digest = digest','d.gate.digest = digest\n    d.authenticated=raw')
    text=replace(text,'d.Stage = "channel_fence"','''d.Stage = "channel_fence"
    if d.ahead32(c,m,anchor,time.Now()) {
        d.Stage="channel_mixed"
        d.transient=true
        d.gate.ahead=hash(anchor.Data["record"])
        return
    }''')
    text=replace(text,'g := d.guard\n\treturn g.seq == d.From','''g := d.guard
    if g.ahead!=([32]byte{}) && (next.Generation!=g.prior+1 || next.Pending!=0 || next.Grant!=1 ||
        hash(r.Record)!=g.ahead || d.gate.digest!=g.ahead) {return false}
	return g.seq == d.From''')
    install('agent',Path('.'))
    p.write_text(s)
    r.write_text(text)


if __name__=='__main__':
    os.umask(0o077)
    if sys.argv[1:]==['control']:
        control()
    elif sys.argv[1:]==['agent']:
        agent()
    else:
        ap=argparse.ArgumentParser(description=__doc__)
        ap.add_argument('--root',required=True,type=Path)
        ap.add_argument('--out',required=True,type=Path)
        args=ap.parse_args()
        build(args.root,args.out)
