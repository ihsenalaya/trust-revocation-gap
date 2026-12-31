package main
import (
 "context"
 "crypto/ed25519"
 "crypto/rand"
 "os"
 "time"
 "encoding/base64"
 "encoding/json"
 "strconv"
 "trg31/agent/internal/track32"
 "trg31/agent/internal/fence32"
)

// From the controlled evidence service all the way to an independent map read.
// Only the two authority keys are provisioned out of band. No operational
// status, clock or decision field is synthesized here.
func nativeReader(a *api,c config,cfg fence32.Config, cg cgroup, pod,cid string, q *pins, current *lease, counts func()[2]counters)func(uint64){
 idleSuffix32="-"+env("RUN")
 pub,priv,e:=ed25519.GenerateKey(rand.Reader);must(e)
 dir,e:=os.MkdirTemp("/state","agent-");must(e)
 store,e:=track32.Open(dir,cfg.ScopeHash(),pod,env("RUN"),track32.SHA(pub),priv.Seed());must(e)
 trace("report_key",map[string]any{"public":base64.StdEncoding.EncodeToString(pub)})
 s:=service{cfg:c,api:a,session:pod,proof:&evidence{authority:cfg,store:store}}
 return func(hint uint64){
  begin:=mono()
  ctx,cancel:=context.WithTimeout(context.Background(),2500*time.Millisecond);defer cancel()
  pods,e:=a.list(ctx);must(e)
  checkRV(len(pods)==1&&pods[0].Metadata.UID==pod)
  p:=pods[0]
  dep,e:=a.owner(ctx,p);must(e)
  gate,run,e:=running(p,c);must(e);checkRV(!gate&&run==cid)
  var ata assessment
  var r response
  var first uint64
  for i:=0;i<8;i++{
   log:=startTrace32(ctx,*current)
   s.reading32=log
   ata,r,e=s.decision32(context.WithValue(ctx,traceKey32{},log))
   if e==nil{break}
   checkRV(current.Grant==1 || first!=0)
   if first==0{
    // Match the native fail-closed path. Keep this interval separate
    // from a coherent acknowledgement of the new generation.
    v:=counts()
    active,hi,err:=q.replace(current.deny());must(err);*current=active
    first=hi
    trace("unavailable",map[string]any{"lo":active.ActiveLo,"hi":hi,"before":v,"hint":hint,"begin":begin,"gets":log.Gets,"stage":log.Stage})
   }
   time.Sleep(20*time.Millisecond)
  }
  must(e)
  checkRV(ata.Metadata.UID==env("ASSESS_UID")&&r.Data["workloadUID"]==dep&&dep==env("WORK_UID"))
  cutoff,e:=s.remember(r,sample());must(e)
  again,e:=a.reread(ctx,p);must(e)
  gate,run,e=running(again,c);must(e);checkRV(!gate&&run==cid)
  verify,e:=resolve(pod,cid);must(e);verify.file.Close()
  checkRV(verify.parent==cg.parent && verify.child==cg.child)
  b:=binding{pod,ata.Metadata.UID,dep,cid,cg.parent,cg.child}
  next,e:=transition(c,*current,b,r,sample(),applied(ata,r.Data["generation"]));must(e)
  checkRV(r.Data["generation"]==strconv.FormatUint(next.Generation,10))
  if next.Grant!=0 {
   checkRV(first==0&&cutoff>bootTime()&&s.reading32.grantOK(*current,next,r,bootTime()))
   next.Deadline=min(next.Deadline,cutoff)
  }
  checkRV(ctx.Err()==nil && next.Pending==0)
  if current.Generation==next.Generation {
   checkRV(*current==next && current.Grant==1)
   trace("poll",map[string]any{"g":next.Generation,"begin":begin,"end":r.Received,"hint":hint});return
  }
  checkRV((next.Grant==1 && current.Generation==0 && r.Data["state"]=="TRUSTED") ||
  (next.Grant==0 && current.Generation>0 && r.Data["state"]=="REVOKED" && current.Deadline>bootTime()))
  v:=counts()
  active,hi,e:=q.replace(next);must(e);*current=active
  trace("activation",map[string]any{"g":active.Generation,"grant":active.Grant,"hint":hint,"begin":begin,"t1":r.Received,
   "lo":active.ActiveLo,"hi":hi,"before":v,"record_sha256":fence32.SHA(r.Record),"boot_ns":bootTime(),"deadline":active.Deadline,
   "gets":s.reading32.Gets,"state":r.Data["state"],"op":r.Data["operational"]})
  rec:=map[string]any{"session":pod,"g":active.Generation,"grant":active.Grant,"lo":active.ActiveLo,"hi":hi,"parent":cg.parent,
       "child":cg.child,"record_sha256":fence32.SHA(r.Record)}
  must(store.Put(rec,os.Stdout))
  var raw fence32.Record;must(json.Unmarshal([]byte(r.Record),&raw))
  checkRV(raw.Binding.AssessmentUID==b.Assessment&&raw.Binding.WorkloadUID==dep)
 }
}
