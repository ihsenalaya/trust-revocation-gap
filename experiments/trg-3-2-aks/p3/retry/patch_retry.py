"""Checked delta applied after P3/3.2 in the isolated Go module only."""
from pathlib import Path


def apply_retry(inject, directory):
    base=Path("internal/controller")
    fleet=Path("internal/fleet")
    for package,filename in ((base,"proof.go"),(base,"proof_test.go"),(fleet,"fair.go"),(fleet,"fair_test.go")):
        with (package/("p3retry_"+filename)).open("xb") as out:
            out.write((directory/filename).read_bytes())
    inject(fleet/"plan.go",[
        ('"^pg-(13|15|17|20)-00$"','"^pr-(15|17)-00$"')
    ])
    inject(base/"multirun.go",[
        ('n!=map[string]int{"pg-13-00":4,"pg-15-00":1,"pg-17-00":1,"pg-20-00":2}[p.Targets[0].Workload]',
         'n!=1 || (p.Targets[0].Workload!="pr-15-00" && p.Targets[0].Workload!="pr-17-00")'),
        ('serial:=uint64(0)','''serial:=uint64(0)
 previous:=make([]string,len(jobs))
 retryLast:=false'''),
        ('completion:=q.Finish(i,r.end,r.err!=nil,r.next)','''completion:=q.Finish(i,r.end,r.err!=nil,r.next)
  previous[i]=""
  if r.err!=nil&&!completion.Exhausted{previous[i]=r.id}'''),
        ('"result":errorKind(r.err),"due_ns"', '"stage":prWhere(r.err),"reason":prReason(r.err),"result":errorKind(r.err),"due_ns"'),
        ('task,ok:=q.Take(now)','''var task fleet.Start
   var ok bool
   retryReady:=q.RetryReady(now)
   if waiting {task,ok=q.Take(now)} else {task,ok,retryReady=q.TakeFair(now,retryLast)}'''),
        ('i:=task.Index','''i:=task.Index
   lane:="normal"
   if task.Attempt>1 {lane="retry"}
   if !waiting{retryLast=task.Attempt>1}'''),
        ('"attempt":task.Attempt,"ready":task.Ready', '"lane":lane,"retry_of":previous[i],"retry_ready":retryReady,"attempt":task.Attempt,"ready":task.Ready'),
    ])
    inject(base/"multibudget.go",[
        ('manyKube.WithLabelValues(statusKind(n)).Inc()', '''if s,_:=req.Context().Value(prCodeKey{}).(*prStatus);s!=nil{s.code.Store(int64(n))}
 manyKube.WithLabelValues(statusKind(n)).Inc()''')
    ])
    # Carry per-slot IDs into both renewal publication phases.
    inject(base/"p3fix_renew.go",[
        ('b,e:=json.Marshal(f.desired)','ctx:=context.WithValue(ctx,dispatchID{},fmt.Sprintf("%s-pre-%02d",session,i))\n  b,e:=json.Marshal(f.desired)'),
        ('if e:=c.save(ctx,f,&f.public,channel31,f.desired.data("applied"))',
         'ctx:=context.WithValue(ctx,dispatchID{},fmt.Sprintf("%s-pre-%02d",session,i))\n  if e:=c.save(ctx,f,&f.public,channel31,f.desired.data("applied"))')
    ])
    src=base/"trg31.go"
    text=src.read_text()
    i=text.index('if err := c.Get(ctx, c.key(c.name), &f.ata);')
    j=text.index('if c.verifyTarget!=nil && !c.verifyTarget(&f.ata)',i)
    u=text.index('for _, item := range []struct {',j)
    v=text.index('if f.anchor.ResourceVersion == "" {',u)
    inject(src,[
        ('apierrors "k8s.io/apimachinery/pkg/api/errors"',''),
        (text[i:j],'if err:=c.prSubject(ctx,f);err!=nil{return err}\n '),
        (text[u:v],'if err:=c.prChannels(ctx,f);err!=nil{return err}\n '),
        ('return c.Create(ctx, cm)','return c.prWrite(ctx,f,cm,name,data,true)'),
        ('if err := c.Update(ctx, next); err != nil {','if err := c.prWrite(ctx,f,next,name,data,false); err != nil {'),
        ('if err := c.load(ctx, &f); err != nil {\n\t\treturn err','if err := c.load(ctx, &f); err != nil {\n\t\treturn prStage("load",err)'),
        ('statusErr := c.status(ctx, &f, op)\n\treturn errors.Join(sourceErr, actionErr, statusErr)',
         'statusErr := c.status(ctx, &f, op)\n\treturn errors.Join(prStage("source",sourceErr),prStage("enforce",actionErr),prStage("status",statusErr))'),
        ('if err := c.save(ctx, &f, &f.public, channel31, x.data(op)); err != nil {\n\t\treturn err',
         'if err := c.save(ctx, &f, &f.public, channel31, x.data(op)); err != nil {\n\t\treturn prStage("publish",err)'),
    ])
    inject(base/"trg31_effects.go",[
        ('return errors.Join(npErr, cnErr, evErr)','return errors.Join(prStage("network",npErr),cnErr,prStage("evict",evErr))'),
        ('left, err := c.targets(ctx, f)\n\tif err != nil {\n\t\terrs = append(errs, err)',
         'left, err := c.targets(ctx, f)\n\tif err != nil {\n\t\terrs = append(errs, prStage("cohort_read",err))'),
        ('errs = append(errs, errors.New("termination or replacement still visible"))',
         'errs = append(errs, prStage("cohort_visible",errors.New("termination or replacement still visible")))'),
        ('for pass := 0; pass < 3; pass++ {\n\t\tgot := empty()', '''for pass := 0; pass < 3; pass++ {
        // For a new, unpinned denial only: atomic named POST cannot update
        // another object. Always follow it with the original strict GET.
        if pass==0 && c.prCreateFirst(f,allow,want,pin) {
            clone:=want.DeepCopyObject().(client.Object)
            err:=c.Create(ctx,clone)
            if err!=nil && !apierrors.IsAlreadyExists(err){return err}
            if err==nil {
                created=clone.GetUID()
                if created=="" || clone.GetResourceVersion()==""{return errors.New("missing policy identity")}
            }
            continue
        }
        got := empty()'''),
    ])


if __name__=="__main__":
    scope={"__name__":"parent32"}
    script=Path("/extension/patch32.py")
    exec(compile(script.read_bytes(),str(script),"exec"),scope)
    apply_retry(scope["inject"],Path("/extension"))
