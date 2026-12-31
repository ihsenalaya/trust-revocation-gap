"""Produce a separate agent context and a Pod pair with a different in-container path only."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import sys

HERE = Path(__file__).resolve().parent
BASE = '1d465e8f92b2f4c3cfa5821c9debeb6385ff93c4e36ee97b4dee9875e85b610e'
PINS = {
    'main.go': '5898f1055fa9cb6e21d05161b4d401ff505c6f6c66665269b746f9e7a4833e8b',
    'kernel.go': 'fd37f312b5506afee5661fddab94d3383f8dcf9235220df6c72c73d71cad2c3d',
    'agent32.go': '9c7d240b932e78a65c1f671355f6265584976050f47f3c3d9935773683e6a012',
    'retire.go': '432af47647e62291594d0d54e7f3eec8d86b3a1c55429416dc116da822e3b06d'
}
CHECK = '''package main
import (
  "errors"
  "fmt"
  "os"
  "syscall"
  "golang.org/x/sys/unix"
)
// Do not format an error string, path, object or identity on the failure channel.
func errno32(e error) int {
 var code syscall.Errno
 if errors.As(e,&code){return int(code)}
 return 0
}
func stage32(phase string,e error){
 if e!=nil {fmt.Fprintf(os.Stderr,"trg32-check stage=%s errno=%d\\n",phase,errno32(e))}
}
func fs32(kind,path string,magic int64) error {
 var st unix.Statfs_t
 if e:=unix.Statfs(path,&st);e!=nil{return e}
 if st.Type!=magic {
  fmt.Fprintf(os.Stderr,"trg32-check mount=%s type=%x mismatch\\n",kind,uint64(st.Type))
  return reject
 }
 if kind=="pins" && st.Flags & unix.ST_RDONLY != 0 {return unix.EROFS}
 return nil
}
'''
TEST='''package main
import("testing"; "syscall";"os";"errors")
func TestPin32(t *testing.T){
 if bpffs!="/trg32-pins"||pinBase!="/trg32-pins/trg32" {t.Fatal("mount")}
 e:=&os.PathError{Op:"mkdir",Path:"not logged",Err:syscall.EROFS}
 if errno32(e)!=int(syscall.EROFS)||errno32(errors.New("not logged"))!=0{t.Fatal("errno")}
 if fs32("fixture",t.TempDir(),-1)==nil {t.Fatal("magic mismatch")}
 if fs32("fixture",t.TempDir()+"/missing",-1)==nil {t.Fatal("missing")}
}
'''


def need(ok):
    if not ok:
        raise ValueError('input or scope mismatch')


def sha(b):
    return hashlib.sha256(b).hexdigest()


def replace(s,old,new):
    need(s.count(old)==1)
    return s.replace(old,new)


def annotated(s,name,first,marks):
    """Report a fixed phase on errors only. Keep the original result, including refusals."""
    start=s.index('func '+name+'(')
    stop=s.index('\n}',start)
    head,body,tail=s[:start],s[start:stop],s[stop:]
    body=replace(body,') error {\n',') (checkErr32 error) {\n') if body.count(') error {\n')==1 else body.replace(') error {\n',') (checkErr32 error) {\n',1)
    need('(checkErr32 error)' in body)
    body=body.replace(') (checkErr32 error) {\n',') (checkErr32 error) {\n\tstage := "'+first+'"\n\tdefer func(){stage32(stage,checkErr32)}()\n',1)
    for code,marker in marks:
        body=replace(body,marker,'stage="'+code+'"\n\t'+marker)
    return head+body+tail


def stage():
    raw={k:Path(k).read_bytes() for k in PINS}
    need({k:sha(v) for k,v in raw.items()}==PINS)
    code={k:v.decode('utf8') for k,v in raw.items()}
    text=code['main.go']
    text=replace(text,'if os.Geteuid() != 0 || checkFS(bpffs, unix.BPF_FS_MAGIC) != nil || checkFS(cgRoot, unix.CGROUP2_SUPER_MAGIC) != nil || secureDir(gates) != nil {',
      '''if os.Geteuid()!=0{return reject}
      stage="run.bpffs"
      if err:=fs32("pins",bpffs,unix.BPF_FS_MAGIC);err!=nil{return err}
      stage="run.cgroup2"
      if err:=fs32("cgroup",cgRoot,unix.CGROUP2_SUPER_MAGIC);err!=nil{return err}
      stage="run.gates_mode"
      if secureDir(gates)!=nil {''')
    text=annotated(text,'(s *service) run','run.uid',[
      ('run.gates_open','dir, e := os.Open(gates)'),
      ('run.gates_lock','if e = unix.Flock('),
      ('run.pins_mkdir','if e = os.Mkdir(pinBase'),
      ('run.pins_mode','if secureDir(pinBase)'),
      ('run.evidence','s.proof, e = s.startEvidence()'),
      ('run.startup','if e = s.revokeAbsent(nil, "startup")'),
      ('run.ca','s.api, e = newAPI(s.cfg)'),
      ('run.metrics','httpServer, e := s.metrics.listen()'),
      ('run.cycle','e = s.cycle(call)')])
    text=annotated(text,'execute','entry.scope',[
        ('entry.object','spec, e := object('),('entry.session','session, e := os.ReadFile('),
        ('entry.mode','switch {')])
    text=annotated(text,'(s *service) initial','init.gate',[
        ('init.owner','if _, e = s.api.owner'),('init.reread','current, e := s.api.reread'),
        ('init.recheck','gate, id, e := running'),('init.cgroup','cg, e := resolve('),
        ('init.attach','return attach(')])
    text=annotated(text,'(s *service) syncPod','sync.scope',[
        ('sync.attach','if _, e := os.Lstat('),('sync.acquire','q, old, e := acquire('),
        ('sync.owner','dep, e := s.api.owner'),('sync.cg','cg, e := resolve('),
        ('sync.links','if q.validate(cg.parent) != nil {'),('sync.readback','var verified lease'),
        ('sync.emit','if e = s.emit(q, old'),('sync.publish','return publish('),
        ('sync.transition','next, e := transition(')])
    code['main.go']=replace(text,'return s.revokeAbsent(nil, "api_unavailable")','stage32("cycle.list",e);return s.revokeAbsent(nil, "api_unavailable")')
    text=replace(code['kernel.go'],'const bpffs = "/sys/fs/bpf"', 'const bpffs = "/trg32-pins"')
    code['kernel.go']=annotated(text,'attach','attach.scope',[
       ('attach.mkdir','if e := os.Mkdir('),('attach.collection','coll, e := ebpf.NewCollection'),
       ('attach.map_init','if e = coll.Maps[grantName].Update'),('attach.map_pin','if e = coll.Maps[n].Pin'),
       ('attach.link','f, e := link.AttachRawLink'),('attach.link_pin','e = f.Pin(')])
    text=code['agent32.go']
    text=replace(text,'func (s *service) startEvidence() (*evidence, error) {',
        '''func (s *service) startEvidence() (_ *evidence, checkErr32 error) {
        stage:="evidence.scope"
        defer func(){stage32(stage,checkErr32)}()''')
    for codepoint,marker in [('seed','seed, e := signingSeed(c)'),('mode','base := os.Getenv("TRG32_STATE_DIR")'),
       ('fs','if unix.Statfs(base,'),('mkdir','if e = os.Mkdir(path,'),('path','if secureDir(path)'),
       ('open','d, e := os.Open(path)'),('lock','if unix.Fstat(int(d.Fd()),'),('journal','j, e := track32.Open(')]:
        text=replace(text,marker,'stage="evidence.'+codepoint+'"\n\t'+marker)
    code['agent32.go']=text
    code['retire.go']=annotated(code['retire.go'],'(s *service) retire','retire.scope',[
      ('retire.open','root, e := os.Open'),('retire.lock','if unix.Flock('),('retire.ca','api, e := newAPI'),
      ('retire.namespace','if _, _, e = api.get(ctx, "/api'),('retire.pods','if _, _, e = api.get(ctx, api.base()'),
      ('retire.cg','cg, e := os.Open'),('retire.dead','if unix.Fstat('),
      ('retire.events','child, err := openBelow'),('retire.acquire','q, l, e := acquireMode'),
      ('retire.lease','if dead.Ino != l.Parent'),('retire.entries','entries, e := os.ReadDir('),
      ('retire.gate','f, e := openBelow('),('retire.remove','if e = unix.Unlinkat(')])
    for name,value in [('pilot32diag.go',CHECK),('pilot32diag_test.go',TEST)]:
        with Path(name).open('x') as out:
            out.write(value)
    for name,src in code.items():
        Path(name).write_text(src)


def build(aks,dest):
    sys.path.insert(0,str(HERE.parents[1]/'images'))
    from context import project,sums,NEW_PATH
    p=project('agent',None,aks.resolve())
    need(sha(sums(p))==BASE)
    p[NEW_PATH+'pilot/pinfix.py']=Path(__file__).read_bytes().replace(b'\r\n',b'\n')
    p['compile.sh']=replace(p['compile.sh'],b'  "$CLANG" --version',
       b'  python3 -I -B "$lab/pilot/pinfix.py" stage\n  gofmt -w main.go kernel.go retire.go agent32.go pilot32*.go\n  "$CLANG" --version')
    p['SHA256SUMS']=sums({k:v for k,v in p.items() if k not in ('Dockerfile','SHA256SUMS')})
    dest.mkdir(mode=0o700,parents=False,exist_ok=False)
    for k,data in p.items():
        path=dest/k
        path.parent.mkdir(parents=True,exist_ok=True)
        with path.open('xb') as f:
            f.write(data)
    print('agent-c03',sha(sums(p)))


def render(src,digest):
    need(re.fullmatch('[a-f0-9]{64}',digest) and len(src['items'])==2)
    for obj,role in zip(src['items'],('agent','retire')):
        name=obj['metadata']['name']
        need(re.fullmatch('trg32-pilot-c-[0-9]{2}-'+role,name))
        run=name.rsplit('-',1)[0]
        need(run not in ('trg32-pilot-c-01','trg32-pilot-c-02'))
        need(obj['metadata']['namespace']=='trg31-system' and obj['kind']=='Pod')
        spec=obj['spec']
        vol,=[v for v in spec['volumes'] if v['name']=='pins']
        need(vol['hostPath']=={'path':'/sys/fs/bpf/'+run,'type':'DirectoryOrCreate'})
        c,=spec['containers']
        need(c['image'].endswith('@sha256:'+digest) and c['name']==role)
        mount,=[m for m in c['volumeMounts'] if m['name']=='pins']
        need(mount=={'name':'pins','mountPath':'/sys/fs/bpf','readOnly':False})
        mount['mountPath']='/trg32-pins'
    return src


def cli():
    p=argparse.ArgumentParser()
    modes=p.add_subparsers(dest='operation',required=True)
    b=modes.add_parser('build')
    b.add_argument('--aks-root',type=Path,required=True)
    b.add_argument('--dest',type=Path,required=True)
    modes.add_parser('stage')
    r=modes.add_parser('render')
    r.add_argument('--input',type=Path,required=True)
    r.add_argument('--output',type=Path,required=True)
    r.add_argument('--digest',required=True)
    args=p.parse_args()
    if args.operation=='build':
        build(args.aks_root,args.dest)
    elif args.operation=='stage':
        stage()
    else:
        raw=render(json.loads(args.input.read_bytes()),args.digest)
        with args.output.open('xb') as f:
            f.write((json.dumps(raw,sort_keys=True,separators=(',',':'))+'\n').encode())


if __name__=='__main__':
    cli()

