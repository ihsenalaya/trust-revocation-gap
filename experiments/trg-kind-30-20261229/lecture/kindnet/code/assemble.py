"""Assemble un espace privé NEUF depuis les seules sources épinglées du laboratoire 2.2."""
from pathlib import Path
import argparse, difflib, hashlib, json, shutil
HERE=Path(__file__).resolve().parent
MAPPING={
 'tools/main.go':'work/operator/cmd/main.go',
 'tools/artifacttrustassessment_controller.go':'work/operator/internal/controller/artifacttrustassessment_controller.go',
 'tools/controlledevidence.go':'work/operator/internal/collector/controlledevidence.go',
}
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()

def changes():
    """Modifications par ancres uniques. Aucun remplacement ambigu."""
    return {
    'src/p14.py':[
      ('\n}\nSECOND =', '''
    "trap0": (0, ["sh", "-c", "trap 'exit 0' TERM; sleep 3600 & wait"]),
    "http30": (30, ["httpd", "-f", "-p", "8088", "-h", "/www"]),
    "http0": (0, ["httpd", "-f", "-p", "8088", "-h", "/www"]),
}
SECOND =''')],
    'src/p14_trial.py':[
      ('CAMPAIGN = "trg-kind-20261228t1329z-3b4e2d1"','from . import passive30\nCAMPAIGN = "trg30-20261229t1904z-76c0161"'),
      ('NODES = ["trg-suite-3b4e2d1-worker", "trg-suite-3b4e2d1-worker2"]',
       'NODES = ["trg30-suite-76c0161-worker", "trg30-suite-76c0161-worker2"]'),
      ('    if grace == 0:', '''    if profile in ("http30", "http0"):
        # UID seul. Pas de Secret, jeton, Service ou accès à un autre Pod.
        pod["volumes"] = [dict(name="uid", downwardAPI=dict(items=[
            dict(path="uid", fieldRef=dict(apiVersion="v1", fieldPath="metadata.uid"))]))]
        c["volumeMounts"] = [dict(name="uid", mountPath="/www", readOnly=True)]
    if grace == 0:'''),
      ('p.require(m["labels"][LABEL] == CAMPAIGN, "wrong_campaign")',
       'p.require(m["labels"][LABEL] == CAMPAIGN and m["uid"] == self.expected_namespace_uid, "wrong_campaign")'),
      ('                    trial.setup()', '                    trial.expected_namespace_uid = guard.namespace_uid\n                    trial.setup()'),
      ('            self.control(monitor)','''            monitor.launch(passive30.watch_status, self, monitor)
            if self.meta["profile"].startswith("http"):
                monitor.http_ready = threading.Event()
                monitor.launch(passive30.service, self, monitor)
            self.control(monitor)
            if self.meta["profile"].startswith("http"):
                p.require(monitor.http_ready.is_set(), "no_service_baseline")'''),
      ('            self.available = self.call(','''            proof = self.srv.RequestHandlerClass.store.clock30[2]
            self.emit(dict(probe="publication", stages=proof, **o.start()))
            self.available = self.call('''),
      ('def run(*, campaign, attempt, namespace, profile, pilot, long, block, **kwargs):',
       'def run(*, campaign, attempt, namespace, profile, pilot, long, block, guard, plan_entry, **kwargs):'),
      ('    o.check_ns(namespace)\n    scope =', '''    guard.validate_trial(plan_entry, namespace, attempt, campaign, profile, pilot, block, long)
    o.check_ns(namespace)
    scope ='''),
      ('experiment="P1-long" if long else "P4+P1"','experiment="P14-3.0"')],
    'src/p14_live.py':[
      ('from .lab import source_path\nAGENT = source_path("tools/p14-agent")','AGENT = ROOT / "tools/p14-agent"'),
      ('duration_s=235','duration_s=450'),
      ('"trg-[a-z0-9-]+-worker[0-9]*"', '"trg30-suite-76c0161-worker2?"')],
    'src/p14_follow.py':[
      ('EXTRA_S = 10','EXTRA_S = 0'),('LIMIT_S = 30','LIMIT_S = 120'),
      ('BEFORE_REFERENCE_S = 90','BEFORE_REFERENCE_S = 120'),
      ('original_s=60 if long else 1','original_s=120'),('stable_ns=p.SECOND, version=2','stable_ns=p.SECOND, version=3')],
    'src/p14_agent.go':[
      ('strings.HasPrefix(host, "trg-")','(host=="trg30-suite-76c0161-worker" || host=="trg30-suite-76c0161-worker2")'),
      ('func proc(pid int) obj {',r'''// Champs 14 et 15 en ticks, champ 22 pour l'identité. Une lecture indisponible reste inconnue.
func cpu30(base, ticks string) obj {
    raw, err := os.ReadFile(base+"/stat")
    if err != nil {return nil}
    text := string(raw)
    i := strings.LastIndex(text,")")
    if i<0 {return nil}
    f := strings.Fields(text[i+1:])
    if len(f)<20 {return nil}
    must(f[19]==ticks,"cpu_pid_reuse")
    u,e := strconv.ParseUint(f[11],10,64)
    s,g := strconv.ParseUint(f[12],10,64)
    if e!=nil || g!=nil {return nil}
    return obj{"user_ticks":u,"system_ticks":s}
}
func usage30(dir string) any {
    raw,err := os.ReadFile(dir+"/cpu.stat")
    if err!=nil {return nil}
    for _,line:=range strings.Split(string(raw),"\n") {
        f:=strings.Fields(line)
        if len(f)==2 && f[0]=="usage_usec" {
            if n,e:=strconv.ParseUint(f[1],10,64);e==nil {return n}
        }
    }
    return nil
}
func proc(pid int) obj {'''),
      ('_, _, after := stat(pid)','cpu := cpu30(base,ticks)\n\t_, _, after := stat(pid)'),
      ('return obj{"pid": pid, "state": state','return obj{"cpu":cpu, "pid": pid, "state": state'),
      ('item["cgroup_removed"] = os.IsNotExist(err)','item["cgroup_removed"] = os.IsNotExist(err)\n\titem["usage_usec"] = nil'),
      ('pending := []string{t.dir}','item["usage_usec"] = usage30(t.dir)\n\t\tpending := []string{t.dir}')],
    'work/scripts/phase10/evidence_source.py':[
      ('        self.lock = threading.RLock()','''        self.lock = threading.RLock()
        self.clock30 = {}'''),
      ('            record = self._sign(statement)','''            def mark30():
                return [time.monotonic_ns(), time.time_ns(), time.monotonic_ns()]
            stamps = {"sign_start":mark30()}
            record = self._sign(statement)
            stamps["signed"] = mark30()'''),
      ('                os.fsync(f.fileno())','''                stamps["before_fsync"] = mark30()
                os.fsync(f.fileno())
                stamps["after_fsync"] = mark30()'''),
      ('            record["server_committed_at"] = now_iso()','''            record["server_committed_at"] = now_iso()
            stamps["committed"] = mark30()
            self.clock30[version] = stamps''')],
    'work/operator/internal/trgtrace/trace.go':[
      ('var cf, sf *os.File','var cf, sf, stages *os.File'),
      ('sf = open("TRG_STATUS") }','sf = open("TRG_STATUS"); stages = open("TRG_STAGES") }'),
      ('func Status(ctx context.Context, phase, uid, name, rv, state, action string, failed bool) {',
       '''func Stage(ctx context.Context, phase, uid, name, rv, state string) {
    before:=Mono()
    utc:=time.Now().UnixNano()
    write(stages,map[string]any{"phase":phase,"reconcile_id":ID(ctx),"request_id":Request(ctx),"uid":uid,"name":name,"resource_version":rv,"state":state,"before_ns":before,"utc_ns":utc,"mono_ns":Mono()})
}
func Status(ctx context.Context, phase, uid, name, rv, state, action string, failed bool) {
    before:=Mono()'''),
      ('write(sf, map[string]any{','write(sf, map[string]any{"before_ns":before,')],
    'work/operator/internal/controller/artifacttrustassessment_controller.go':[
      ('ctx = trgtrace.Rec(ctx)','ctx = trgtrace.Rec(ctx)\n\ttrgtrace.Stage(ctx,"entry","",req.Name,"","")'),
      ('now := time.Now()\n\treconcileStart := now','''trgtrace.Stage(ctx,"cache",string(ata.UID),ata.Name,ata.ResourceVersion,string(ata.Status.TrustState))
    now := time.Now()
    reconcileStart := now'''),
      ('record.EnforcementAction = action','record.EnforcementAction = action\n\t\t\ttrgtrace.Stage(ctx,"apply",string(ata.UID),ata.Name,ata.ResourceVersion,string(action))')],
    'work/operator/internal/collector/controlledevidence.go':[
      ('now := time.Now()\n\tswitch resp.Statement.Status {','''trgtrace.Stage(ctx,"verified","","","",resp.Statement.Status)
    now := time.Now()
    switch resp.Statement.Status {''')],
    'work/operator/cmd/main.go':[
      ('mono := trgtrace.Mono()','rid := request30.Add(1)\n\tmono := trgtrace.Mono()'),
      ('code := 0\n\tif resp != nil {','''code := 0
    audit := ""
    if resp != nil {
        audit = resp.Header.Get("Audit-Id")'''),
      ('"reconcile_id": trgtrace.ID(req.Context()),','"request_number":rid,"audit_id":audit,"reconcile_id": trgtrace.ID(req.Context()),'),
      ('var sequence atomic.Uint64','var request30 atomic.Uint64\nvar sequence atomic.Uint64')]
    }
def assemble(base,destination):
    pins=json.loads((HERE.parent/'plan'/'sources.json').read_text())
    for name,digest in pins.items():
        path=base/name
        if not path.is_file() or path!=path.resolve() or sha(path)!=digest:raise ValueError('source incorrecte '+name)
    destination.mkdir(mode=0o700)
    for name in ['tools','raw','pilots','inventory','logs','tmp','src']:
        (destination/name).mkdir(mode=0o700)
    for name in pins:
        if name in MAPPING:continue
        output=destination/name
        output.parent.mkdir(exist_ok=True,parents=True)
        shutil.copyfile(base/name,output)
    patch=[]
    for name,edits in changes().items():
        target=destination/name
        original=target.read_text()
        text=(base/next((n for n,v in MAPPING.items() if v==name),name)).read_text()
        for before,after in edits:
            if text.count(before)!=1:raise ValueError(('ancre ambiguë',name,before))
            text=text.replace(before,after)
        target.write_text(text)
        previous=(base/next((n for n,v in MAPPING.items() if v==name),name)).read_text()
        patch.extend(difflib.unified_diff(previous.splitlines(True),text.splitlines(True),
                     fromfile='a/'+name,tofile='b/'+name,n=0))
    shutil.copyfile(HERE/'passive30.py',destination/'src/passive30.py')
    (destination/'instrument.patch').write_text(''.join(patch))
    return destination

if __name__=='__main__':
    a=argparse.ArgumentParser()
    for arg in ('base','dest'):a.add_argument(arg,type=Path)
    p=a.parse_args()
    assemble(p.base.resolve(),p.dest)
