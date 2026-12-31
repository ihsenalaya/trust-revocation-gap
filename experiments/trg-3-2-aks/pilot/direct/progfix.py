"""C05 overlay: bind each TRG cgroup link to its local pinned program, without GET_FD_BY_ID."""
from pathlib import Path
import argparse
import hashlib
import sys

HERE=Path(__file__).resolve().parent
sha=lambda b:hashlib.sha256(b).hexdigest()

def need(value):
    if not value:
        raise ValueError('C05 source invariant')

def build(aks,dest):
    sys.path[:0]=[str(HERE),str(HERE.parents[1]/'images')]
    import pinfix, cgfix
    from context import sums,NEW_PATH
    cgfix.build(aks,dest)
    files={p.relative_to(dest).as_posix():p.read_bytes() for p in dest.rglob('*') if p.is_file()}
    need(sha(sums(files))=='fc76c627332f1841217e1d6c22ccb4e7eb8b0e2141cfc331f5e74f571fe0946b')
    key=NEW_PATH+'pilot/progfix.py'
    files[key]=Path(__file__).read_bytes().replace(b'\r\n',b'\n')
    files['compile.sh']=pinfix.replace(files['compile.sh'],b'  "$CLANG" --version',
        b'  python3 -I -B "$lab/pilot/progfix.py" stage\n  gofmt -w kernel.go retire.go pilot32*.go\n  "$CLANG" --version')
    files['SHA256SUMS']=sums({k:v for k,v in files.items() if k not in ('Dockerfile','SHA256SUMS')})
    for k in (key,'compile.sh','SHA256SUMS'):(dest/k).write_bytes(files[k])
    print('agent-c05',sha(sums(files)))

EXTRA=r'''//go:build linux

package main

import (
 "os"
 "github.com/cilium/ebpf"
)

func programPin32(name string)string{return name+"_prog"}
func sixPins32() [6]string{
 return [6]string{names[0],names[1],programPin32(names[0]),programPin32(names[1]),countName,grantName}
}
func exactPins32(entries []os.DirEntry)bool{
 allowed:=sixPins32()
 if len(entries)!=len(allowed){return false}
 wanted:=make(map[string]bool,len(allowed))
 for _,name:=range allowed{wanted[name]=true}
 for _,f:=range entries{
  if !wanted[f.Name()] || !f.Type().IsRegular(){return false}
  delete(wanted,f.Name())
 }
 return len(wanted)==0
}
func sameProgram32(expected,actual ebpf.ProgramID,known bool)bool{
 return known&&actual!=0&&expected==actual
}
func sameMaps32(ids []ebpf.MapID,ok bool,a,b ebpf.MapID)bool{
 return ok&&a!=0&&b!=0&&a!=b&&len(ids)==2&&((ids[0]==a&&ids[1]==b)||(ids[0]==b&&ids[1]==a))
}
'''

TEST=r'''//go:build linux
package main

import (
 "os"
 "testing"
 "path/filepath"
 "github.com/cilium/ebpf"
)
func TestTRG32PinnedProgram(t *testing.T){
 if !sameProgram32(5,5,true)||sameProgram32(5,5,false)||sameProgram32(0,0,true)||sameProgram32(4,5,true){t.Fatal("pin / link")}
 if !sameMaps32([]ebpf.MapID{6,4},true,4,6)||!sameMaps32([]ebpf.MapID{4,6},true,4,6){t.Fatal("unordered")}
 for _,ids:=range [][]ebpf.MapID{nil,{4},{4,4},{4,5},{4,6,9}}{
  if sameMaps32(ids,true,4,6){t.Fatal("map identity")}
 }
 if sameMaps32([]ebpf.MapID{6,4},false,4,6)||sameMaps32([]ebpf.MapID{4,4},true,4,4){t.Fatal("unknown")}
}
func TestTRG32ExactSixPins(t *testing.T){
 d:=t.TempDir()
 check:=func(expected bool){t.Helper();entries,e:=os.ReadDir(d);if e!=nil||exactPins32(entries)!=expected{t.Fatal("inventory")}}
 for _,n:=range []string{"trg31_counts","trg31_lease","trg31_egress","trg31_ingress","trg31_egress_prog","trg31_ingress_prog"}{
  check(false);if e:=os.WriteFile(filepath.Join(d,n),nil,0600);e!=nil{t.Fatal(e)}
 }
 check(true)
 if e:=os.WriteFile(filepath.Join(d,"other"),nil,0600);e!=nil{t.Fatal(e)}
 check(false)
 if e:=os.Remove(filepath.Join(d,"other"));e!=nil{t.Fatal(e)}
 n:=filepath.Join(d,"trg31_ingress_prog")
 if e:=os.Remove(n);e!=nil{t.Fatal(e)}
 if e:=os.Symlink("trg31_egress_prog",n);e!=nil{t.Fatal(e)}
 check(false)
}
'''

def stage():
    def patch(raw,pairs):
        for old,new in pairs:
            need(raw.count(old)==1)
            raw=raw.replace(old,new)
        return raw
    kernel,retire=Path('kernel.go'),Path('retire.go')
    need(sha(kernel.read_bytes())=='9524f12cac2067007b20604140c515c14e7ce7e0b221caa8db1c1d067d51dc51')
    need(sha(retire.read_bytes())=='a98890e5b49618c9c3b5d608d973322f8c1086e035f4d64935e4567b0dc40e95')
    k=patch(kernel.read_text(),[
        ('if !uid.MatchString(pod) || secureDir(pinBase)', 'if pod!=os.Getenv("TRG32_TARGET_POD_UID") || !uid.MatchString(pod) || secureDir(pinBase)'),
        ('if !uid.MatchString(pod) || number == 0', 'if pod!=os.Getenv("TRG32_TARGET_POD_UID") || !uid.MatchString(pod) || number == 0'),
        ('a, b ebpf.MapID) error {','''a, b ebpf.MapID) (checkErr32 error) {
        stage:="pin.link"
        defer func(){stage32(stage,checkErr32)}()'''),
        ('inf, e := f.Info()', 'stage="pin.link_info"; inf, e := f.Info()'),
        ('cg := inf.Cgroup()', 'stage="pin.cgroup"; cg := inf.Cgroup()'),
        ('prog, e := ebpf.NewProgramFromID(inf.Program)', '''stage="pin.program"
        prog, e := ebpf.LoadPinnedProgram(filepath.Join(dir,programPin32(name)),nil)'''),
        ('pi, e := prog.Info()', 'stage="pin.program_info"; pi, e := prog.Info()'),
        ('if pi.Type != ebpf.CGroupSKB', '''stage="pin.id"
        id,known:=pi.ID()
        if !sameProgram32(inf.Program,id,known){return reject}
        stage="pin.tag"
        if pi.Type != ebpf.CGroupSKB'''),
        ('ids, ok := pi.MapIDs()', 'stage="pin.maps"; ids, ok := pi.MapIDs()'),
        ('!ok || len(ids) != 2 || !(ids[0] == a && ids[1] == b || ids[0] == b && ids[1] == a)','!sameMaps32(ids,ok,a,b)'),
        ('stage = "attach.link"', '''stage="attach.program_pin"
        if e=coll.Programs[n].Pin(filepath.Join(dir,programPin32(n)));e!=nil{return e}
        stage = "attach.link"'''),
        ('q := &pins{spec:', '''entries, err := os.ReadDir(dir)
        if err!=nil{stage32("pin.inventory",err);return nil,l,err}
        if !exactPins32(entries){stage32("pin.inventory",reject);return nil,l,reject}
        q := &pins{spec:'''),
        ('if e != nil {\n\t\t\treturn nil, l, e\n\t\t}\n\t\tif i == 0 {', 'if e!=nil{stage32("pin.map_open",e);return nil,l,e}\n if i == 0 {'),
        ('if e = expected.Compatible(m); e != nil {','if e = expected.Compatible(m); e != nil {stage32("pin.map_spec",e)'),
        ('if e := q.policy.Lookup(uint32(0), &l); e != nil {','if e := q.policy.Lookup(uint32(0), &l); e != nil {stage32("pin.lease",e)'),
        ('if !l.owns(c, pod, l.Parent) {','if !l.owns(c, pod, l.Parent) {stage32("pin.owner",reject)'),
    ])
    r=retire.read_text()
    a=r.index('if e != nil || len(entries) != 4 {')
    b=r.index('stage = "retire.gate"',a)
    r=patch(r[:a]+'if e!=nil||!exactPins32(entries){return reject}\n'+r[b:],[
        ('[]string{names[0], names[1], countName, grantName}', 'sixPins32()'),
        ('if unix.Fstat(int(cg.Fd()), &dead) != nil || dead.Ino == 0 || dead.Nlink != 0 {', '''if err:=unix.Fstat(int(cg.Fd()),&dead);err!=nil{return err}
        if dead.Ino==0{return reject}
        if dead.Nlink!=0 {
            stage="retire.cgroup_not_empty"
            entries,e:=cg.ReadDir(-1)
            if e!=nil{return e}
            if len(entries)!=0{return reject}
        }
        // A retained kernfs bind can keep st_nlink=2. Require the exact inode,
        // zero visible files, ENOENT on events and two proven detached links.
        if dead.Nlink!=0 && dead.Nlink!=2 {'''),
    ])
    need('NewProgramFromID' not in k and 'spec.Compatible(pi)' in k and 'expectedParent = 0' in k)
    kernel.write_text(k)
    retire.write_text(r)
    for name,value in [('pilot32prog.go',EXTRA),('pilot32prog_test.go',TEST)]:
        with Path(name).open('x') as out:out.write(value)

if __name__=='__main__':
    parser=argparse.ArgumentParser()
    modes=parser.add_subparsers(dest='operation',required=True)
    b=modes.add_parser('build')
    b.add_argument('--aks-root',type=Path,required=True)
    b.add_argument('--dest',type=Path,required=True)
    modes.add_parser('stage')
    a=parser.parse_args()
    if a.operation=='build':build(a.aks_root,a.dest)
    else:stage()
