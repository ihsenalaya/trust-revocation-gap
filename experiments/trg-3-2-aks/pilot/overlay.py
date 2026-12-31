"""Patch only the disposable Go staging directory, after assembly of 3.2."""
from pathlib import Path
import sys


def patch(path, pairs):
    text=path.read_text(encoding="utf-8")
    for a,b in pairs:
        if text.count(a)!=1:
            raise ValueError(f"{path.name} drift at {a[:60]}")
        text=text.replace(a,b)
    path.write_bytes(text.encode())


def guard():
    src=Path("cmd/trg32")
    if not (src/"admission32.go").is_file() or not (src/"guard_test.go").is_file():
        raise ValueError("stage controller/overlay.py first")
    patch(src/"guard.go",[
      ('type guard struct {','''type guard struct {
         hostA,hostB,gateSource string'''),
      ('return s.NodeSelector["trg31.io/eligible"] == "true" && safe(c)',
       '''n:=s.NodeSelector["kubernetes.io/hostname"]
       pinned:=regexp.MustCompile("^aks-[a-z0-9-]+$")
       return pinned.MatchString(g.hostA) && pinned.MatchString(g.hostB) && g.hostA!=g.hostB &&
       (n==g.hostA || n==g.hostB) && (s.NodeName==""||s.NodeName==n) &&
       regexp.MustCompile("^/run/trg32-pilot-[a-z0-9-]+$").MatchString(g.gateSource) && safe(c)'''),
      ('h.Path == gateDir && h.Type != nil && *h.Type == v.HostPathDirectory',
       'h.Path == g.gateSource && h.Type != nil && *h.Type == v.HostPathDirectoryOrCreate'),
      ('g := &guard{read: rd,','g := &guard{hostA:os.Getenv("TRG32_HOST_A"),hostB:os.Getenv("TRG32_HOST_B"),gateSource:os.Getenv("TRG32_GATE_PATH"),read: rd,')])
    patch(src/"guard_test.go",[
       ('f.g = &guard{name:', 'f.g = &guard{hostA:"aks-a",hostB:"aks-b",gateSource:"/run/trg32-pilot-test",name:'),
       ('"trg31.io/eligible": "true"','"kubernetes.io/hostname":"aks-a"'),
       ('directory := v.HostPathDirectory','directory := v.HostPathDirectoryOrCreate'),
       ('Path: gateDir, Type: &directory','Path: f.g.gateSource, Type: &directory')])
    (src/"pilot32_test.go").write_text('''package main
import "testing"
func TestTRG32PilotPlacement(t *testing.T){
 f:=fixtureFor("C")
 if !f.g.checkPod(f.p.Spec){t.Fatal("valid worker")}
 f.p.Spec.NodeSelector["kubernetes.io/hostname"]="aks-b"
 if !f.g.checkPod(f.p.Spec){t.Fatal("second worker")}
 f.p.Spec.NodeName="aks-a"
 if f.g.checkPod(f.p.Spec){t.Fatal("inconsistent worker")}
 f.p.Spec.NodeName=""
 f.p.Spec.NodeSelector["kubernetes.io/hostname"]="aks-other"
 if f.g.checkPod(f.p.Spec){t.Fatal("foreign worker")}
 f.p.Spec.NodeSelector["kubernetes.io/hostname"]="aks-a"
 f.g.gateSource="/run/trg32-pilot-other"
 if f.g.checkPod(f.p.Spec){t.Fatal("foreign directory")}
}
''')


def agent():
    if not Path("agent32.go").is_file():
        raise ValueError("stage agent/assemble.py first")
    patch(Path("scope.go"),[
      ('for _, p := range paths(pod, run) {','''if pod!=os.Getenv("TRG32_TARGET_POD_UID") {return found,reject}
      raw,e:=os.ReadFile("/proc/self/mountinfo")
      if e!=nil{return found,e}
      for _, p := range paths(pod, run) {
        if !isolated32(string(raw),p.parent){continue}
        p.parent="."''')])
    patch(Path("main.go"),[
      ('if !uid.MatchString(key) {','if !uid.MatchString(key) || key!=os.Getenv("TRG32_TARGET_POD_UID") {'),
      ('if e != nil {\n\t\treturn e\n\t}\n\tspec, e := object(objectFile, objectSHA)',
       '''if e!=nil||c.Boot!=os.Getenv("TRG32_NODE_BOOT")||c.Node!=os.Getenv("TRG32_NODE_NAME")||!uid.MatchString(os.Getenv("TRG32_TARGET_POD_UID")){return reject}
       spec,e:=object(objectFile,objectSHA)''')])
    (Path("pilot32.go")).write_text(r'''package main
import "strings"
// Require a single read-only view of the actual Pod cgroup, never a parent
// hierarchy. mountinfo's root is relative to the filesystem, not the bind.
func isolated32(raw,parent string)bool{
 var n int
 for _,row:=range strings.Split(raw,"\n"){
  f:=strings.Fields(row)
  if len(f)<6||f[4]!=cgRoot{continue}
  n++
  if f[3]!="/"+parent ||!strings.Contains(","+f[5]+",",",ro,")||!strings.Contains(row," - cgroup2 "){return false}
 }
 return n==1
}
''')
    Path("pilot32_test.go").write_text('''package main
import "testing"
func TestTRG32OnlyPodMount(t *testing.T){
 line:="12 1 0:84 /pod-A /host/cgroup ro,nosuid - cgroup2 cgroup rw"
 if !isolated32(line,"pod-A")||isolated32(line,"pod-B")||isolated32(line+"\\\\n"+line,"pod-A")||
 isolated32("12 1 0:84 /pod-A /host/cgroup rw - cgroup2 cgroup rw","pod-A")||
 isolated32("12 1 0:84 / /host/cgroup ro - cgroup2 cgroup rw","pod-A"){t.Fatal("unsafe cgroup view")}
}
'''.replace('\\\\n','\\n'))
    # A narrowly mounted cgroup is not the hierarchy root. Never interpret
    # ENOENT on a relative Pod path inside itself as evidence of deletion.
    patch(Path("main.go"),[('case len(args) == 1 && args[0] == "run":','''case len(args)==1 && args[0]=="hold":
        if os.Getenv("TRG32_RETIREE")!="1" {return reject}
        time.Sleep(15*time.Minute)
        return nil
    case len(args) == 1 && args[0] == "run":''')])
    patch(Path("retire.go"),[
      ('"strings"', ''),
      ('if !uid.MatchString(key) ||', 'if os.Getenv("TRG32_RETIREE")!="1" || key!=os.Getenv("TRG32_TARGET_POD_UID") || ns!=os.Getenv("TRG32_NAMESPACE_UID")|| !uid.MatchString(key) ||'),
      ('''for _, p := range paths(key, "containerd://"+strings.Repeat("0", 64)) {
		f, err := openBelow(cg, p.parent, unix.O_DIRECTORY)
		if f != nil {
			f.Close()
		}
		if err != unix.ENOENT {
			return reject
		}
	}''',
       '''var dead unix.Stat_t
    if unix.Fstat(int(cg.Fd()),&dead)!=nil||dead.Ino==0||dead.Nlink!=0{return reject}
    child,err:=openBelow(cg,"cgroup.events",unix.O_RDONLY)
    if child!=nil{child.Close();return reject}
    if err!=unix.ENOENT{return reject}'''),
      ('if l.Grant != 0 && l.Deadline > bootTime() {','if dead.Ino != l.Parent || l.Grant != 0 && l.Deadline > bootTime() {')])


if __name__=="__main__":
    if len(sys.argv)!=2 or sys.argv[1] not in ("guard","agent"):
        raise SystemExit("usage: overlay.py guard|agent")
    {"agent":agent,"guard":guard}[sys.argv[1]]()
