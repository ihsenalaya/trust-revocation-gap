"""C04 agent overlay, read-only cgroup namespace path handling. Does not attach locally."""
from pathlib import Path
import argparse
import hashlib
import sys
import re

HERE=Path(__file__).resolve().parent
sha=lambda b:hashlib.sha256(b).hexdigest()
MOUNT=r'''//go:build linux

package main

import (
 "fmt"
 "os"
 "strings"
)

// Both agent and target are required to be BestEffort, on the same pinned
// node. The private root is one container under one sibling Pod. Linux
// reports a path relative to that root, not relative to the host's "/".
// Compare the whole value. Never clean "../", follow it, or use a suffix.
func relative32(raw, parent, target, self, selfCG, path string) bool {
 if !uid.MatchString(target) || !uid.MatchString(self) || target==self || selfCG!="0::/\n" {
  return false
 }
 leaf:="kubepods-besteffort-pod"+strings.ReplaceAll(target,"-","_")+".slice"
 expected:="kubepods.slice/kubepods-besteffort.slice/"+leaf
 if parent!=expected || path!="/sys/fs/cgroup/"+expected { return false }
 expectedRoot:="/../../"+leaf
 n:=0
 for _,row:=range strings.Split(raw,"\n"){
  f:=strings.Fields(row)
  if len(f)<6 || f[4]!=cgRoot {continue}
  n++
  if f[3]!=expectedRoot || !strings.Contains(","+f[5]+",",",ro,") ||
     strings.Contains(","+f[5]+",",",rw,") || !strings.Contains(row," - cgroup2 ") {return false}
 }
 return n==1
}
func mount32(raw,parent,target string) bool {
 bound:=os.Getenv("TRG32_TARGET_CGROUP")
 if bound!="/sys/fs/cgroup/"+parent{return false}
 if isolated32(raw,parent) {return true}
 own,e:=os.ReadFile("/proc/self/cgroup")
 if e!=nil {stage32("mount.self",e);return false}
 ok:=relative32(raw,parent,target,os.Getenv("TRG32_SELF_UID"),string(own),bound)
 if !ok {
  for _,row:=range strings.Split(raw,"\n"){
   f:=strings.Fields(row)
   if len(f)>5 && f[4]==cgRoot{
    fmt.Fprintf(os.Stderr,"trg32-check mount=private root=%t depth=%d parents=%d ro=%t\n",
     string(own)=="0::/\n",strings.Count(f[3],"/"),strings.Count(f[3],"../"),
     strings.Contains(","+f[5]+",",",ro,"))
   }
  }
 }
 return ok
}
'''
TEST=r'''//go:build linux

package main
import("strings";"testing")
func TestPrivateBestEffort32(t *testing.T){
 a:="fd003fca-9e03-4364-8e7c-73027d5c2ed5"
 b:="984ae09e-d433-4d62-a57b-f5f4b21680dd"
 leaf:="kubepods-besteffort-pod"+strings.ReplaceAll(a,"-","_")+".slice"
 parent:="kubepods.slice/kubepods-besteffort.slice/"+leaf
 host:="/sys/fs/cgroup/"+parent
 raw:="12 1 0:84 /../../"+leaf+" /host/cgroup ro,nosuid - cgroup2 cgroup rw"
 ok:=func(line string)bool{return relative32(line,parent,a,b,"0::/\n",host)}
 if !ok(raw){t.Fatal("expected sibling")}
 for _,bad:=range []string{raw+"\n"+raw,
  strings.Replace(raw,"../../","../../../",1),strings.Replace(raw,"../../","../",1),
  strings.Replace(raw,"../../","../../../kubepods-besteffort.slice/",1),
  strings.Replace(raw,"../../","../../fake/../",1),strings.Replace(raw,"../../","",1),
  strings.Replace(raw,"besteffort","burstable",1),strings.Replace(raw," ro,"," rw,",1),
  strings.Replace(raw,"cgroup2","overlay",1),strings.Replace(raw,leaf,"wrong",1),
  strings.Replace(raw,"/host/cgroup","/other",1)} {
   if ok(bad) {t.Fatal("ambiguous root")}
 }
 if relative32(raw,parent,a,b,"0::/other\n",host)||relative32(raw,parent,b,a,"0::/\n",host)||
    relative32(raw,parent,a,a,"0::/\n",host)||relative32(raw,parent,a,b,"0::/\n",host+"/other") {t.Fatal("binding")}
}
'''


def need(v):
    if not v: raise ValueError('C04 projection drift')


def build(aks,dest):
    sys.path[:0]=[str(HERE),str(HERE.parents[1]/'images')]
    import pinfix
    from context import sums,NEW_PATH
    pinfix.build(aks,dest)
    files={p.relative_to(dest).as_posix():p.read_bytes() for p in dest.rglob('*') if p.is_file()}
    need(sha(sums(files))=='a86d9cefefcdec48b6f8a2f577a0275de24e434c0780644362e2cbd80b81ebf5')
    key=NEW_PATH+'pilot/cgfix.py'
    files[key]=Path(__file__).read_bytes().replace(b'\r\n',b'\n')
    files['compile.sh']=pinfix.replace(files['compile.sh'],b'  "$CLANG" --version',
        b'  python3 -I -B "$lab/pilot/cgfix.py" stage\n  gofmt -w scope.go pilot32*.go\n  "$CLANG" --version')
    files['SHA256SUMS']=sums({k:v for k,v in files.items() if k not in ('Dockerfile','SHA256SUMS')})
    for k in (key,'compile.sh','SHA256SUMS'):(dest/k).write_bytes(files[k])
    print('agent-c04',sha(sums(files)))


def stage():
    target=Path('scope.go')
    raw=target.read_bytes()
    need(sha(raw)=='85c69a2d99ca2c3c100abf12b0a3c788a97bfab905ddc178a4910a9d5da639d2')
    need(sha(Path('pilot32.go').read_bytes())=='27c342f357c286b91b91351670d87918422af538d97aa272c9e26b5c8803ab10')
    before=b'if !isolated32(string(raw), p.parent) {'
    need(raw.count(before)==1)
    target.write_bytes(raw.replace(before,b'if !mount32(string(raw), p.parent, pod) {'))
    for name,value in (('pilot32mount.go',MOUNT),('pilot32mount_test.go',TEST)):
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

