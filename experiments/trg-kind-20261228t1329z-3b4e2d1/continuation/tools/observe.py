"""Construct a Go overlay without changing the historical files."""
from pathlib import Path
import subprocess as sp,difflib,os,json
D=Path(__file__).resolve().parents[1]
os.chdir(D)
sp.run(['python3','-B','tools/prepare.py'],check=True)
m=json.loads(Path('tools/overlay.json').read_text())
imp='trgtrace "github.com/ihsenalaya/trust-revocation-gap/operator/internal/trgtrace"'
def change(name,pairs):
    p=D/'work/operator'/name
    dest=D/'tools'/p.name
    text=dest.read_text()if str(p)in m['Replace'] else p.read_text()
    for a,b in [('import (','import (\n'+imp)]+pairs:
        if text.count(a)!=1:raise RuntimeError('unexpected source '+a)
        text=text.replace(a,b)
    out=sp.check_output(['gofmt'],text=True,input=text)
    dest.write_text(out)
    (D/'diff'/(dest.name+'.patch')).write_text(''.join(difflib.unified_diff(p.read_text().splitlines(True),out.splitlines(True),fromfile='a/'+name,tofile='b/'+name)))
    m['Replace'][str(p)]=str(dest)
def status(phase,failed):
    return 'trgtrace.Status(ctx,"'+phase+'",string(ata.UID),ata.Name,ata.ResourceVersion,string(ata.Status.TrustState),string(ata.Status.CurrentEnforcementAction),'+failed+')'
change('cmd/main.go',[
    ('started := time.Now()', 'mono := trgtrace.Mono()\n started := time.Now()'),
    ('"method": req.Method,','"reconcile_id":trgtrace.ID(req.Context()), "start_clock_mono_ns":mono,"headers_clock_mono_ns":trgtrace.Mono(), "method": req.Method,')])
change('internal/controller/artifacttrustassessment_controller.go',[
    ('logger := log.FromContext(ctx)','ctx=trgtrace.Rec(ctx)\n logger := log.FromContext(ctx)'),
    ('collectorCallsTotal.WithLabelValues(string(spec.Type), string(strategy)).Inc()', 'measurement:=trgtrace.Begin(ctx,ata.Spec.ArtifactRef,string(strategy),string(spec.Type))\n measurement.Inc(collectorCallsTotal.WithLabelValues(string(spec.Type), string(strategy)).Inc)'),
    ('coll.Collect(collectCtx, ata.Spec.ArtifactRef)','coll.Collect(measurement.Context(collectCtx), ata.Spec.ArtifactRef)\n measurement.Done(err!=nil)'),
    ('action, hasAction := policy.Decide(composite, ata.Spec.EnforcementPolicy)','action, hasAction := policy.Decide(composite, ata.Spec.EnforcementPolicy)\n trgtrace.Status(ctx,"decision",string(ata.UID),ata.Name,ata.ResourceVersion,string(ata.Status.TrustState),string(action),false)'),
    ('statusErr := r.Status().Update(ctx, &ata)',status('request','false')+'\n statusErr := r.Status().Update(ctx, &ata)\n '+status('response','statusErr!=nil'))])
change('internal/collector/controlledevidence.go',[
    ('httpResp, err := c.Client.Do(req)','if id:=trgtrace.Request(ctx);id!=""{req.Header.Set("X-TRG-Request-ID",id)}\n httpResp, err := c.Client.Do(req)')])
Path('tools/overlay.json').write_text(json.dumps(m,indent=2))
