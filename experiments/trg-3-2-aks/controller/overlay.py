"""Apply only inside the disposable module assembled by build.sh."""
from pathlib import Path
import shutil
import sys

HERE = Path(__file__).resolve().parent
MODULE = "github.com/ihsenalaya/trust-revocation-gap/operator/internal/fence32"


def replace(path, changes):
    text = path.read_text()
    for before, after in changes:
        if text.count(before) != 1:
            raise ValueError(f"{path.name} source drift at {before[:60]!r}")
        text = text.replace(before, after)
    path.write_text(text)


def stage():
    if len(sys.argv) != 2 or sys.argv[1] != "stage" or not Path(".private-stage").is_file():
        raise SystemExit("use build.sh")
    controller = Path("internal/controller")
    guard = Path("cmd/trg32")
    for p, files in ((controller, ["state32.go", "state32_test.go"]),
                     (guard, ["admission32.go", "admission32_test.go"])):
        for f in files:
            shutil.copyfile(HERE / f, p / f)
    shutil.copytree(HERE / "fence32", "internal/fence32", ignore=shutil.ignore_patterns("*.md"))
    replace(Path("internal/collector/controlledevidence.go"), [
        ("OnVerified func(", "OnIntent func(status, reason string)\n OnVerified func("),
        ("if c.OnVerified != nil {", """if c.OnIntent!=nil {
            c.OnIntent(resp.Statement.Status, resp.Statement.Reason)
        }
        if c.OnVerified != nil {""")])
    replace(controller / "trg31.go", [
        ("type control31 struct {", "type control31 struct {\n store state32"),
        ("type frame31 struct {", "type frame31 struct {\n journal core.ConfigMap"),
        ("c.Client = direct", "c.Client = direct\n if e:=c.init32(); e!=nil{return e}"),
        ("var subject, digest, stamp string", "var subject, digest, stamp, status32, reason32 string"),
        ("Client: c.http, OnVerified:", """Client: c.http,
            OnIntent:func(s,r string){status32,reason32=s,r}, OnVerified:"""),
        ("source.DeletionTimestamp == nil &&", "source.DeletionTimestamp == nil && cfg.key==c.store.config.SourceKeyB64 &&"),
        ("valid := err == nil && te == nil &&", """renewable:=old.State==v.TrustStateTrusted && old.Expires.After(now.Add(5*time.Millisecond))
        valid := c.store.config.Accept(string(f.ata.UID),string(f.dep.UID),status32,reason32,renewable) && err == nil && te == nil &&"""),
        ("""x, sourceErr := c.appraise(ctx, &f)
	f.desired = x
	// The channel cannot advance past this durable high-water mark.
	if x.Generation != f.before.Generation {
		t031(c.backend, &f.ata, string(f.dep.UID), x.Generation, x.State)
		b, _ := json.Marshal(x)
		if err := c.save(ctx, &f, &f.anchor, anchor31, map[string]string{"record": string(b)}); err != nil {
			return err
		}
	}""", """rebound,err:=c.recover32(ctx,&f)
        if err!=nil{return err}
        var sourceErr error
        if !rebound { f.desired,sourceErr=c.appraise(ctx,&f) }
        x:=f.desired
        if err=c.commit32(ctx,&f);err!=nil{return err}"""),
        ('if err := c.save(ctx, &f, &f.public, channel31, x.data(op));',
         'if err:=c.confirm32(ctx,&f); err!=nil{return err}\n if err := c.save(ctx, &f, &f.public, channel31, x.data(op));')])
    replace(controller / "trg31_effects.go", [
        ("f.dep = current.dep", "if e:=c.confirm32(ctx,f);e!=nil{return e}\n f.dep = current.dep"),
        ("uid, rv := got.GetUID(), got.GetResourceVersion()", """if e:=c.confirm32(ctx,f);e!=nil{return e}
        uid, rv := got.GetUID(), got.GetResourceVersion()""")])
    replace(guard / "guard.go", [
        ("import (", f'import (\n "{MODULE}"'),
        ("type guard struct {", "type guard struct {\n store fence32.Config"),
        ("var rs apps.ReplicaSet", """journal,e:=g.journal32(ctx)
            if e!=nil{return "journal"}
            var rs apps.ReplicaSet"""),
        ('if x["decidedAt"] !=', """if !g.validate32(ctx,journal,anchor.Data["record"],n){return "journal-fence"}
         if x["decidedAt"] !="""),
        ("if !g.valid() || os.Getenv", """g.store,e=fence32.FromEnv(ns,g.work,g.image,g.mode)
            if e!=nil{log.Fatal("invalid TRG32 journal")}
            if !g.valid() || os.Getenv""")])
    replace(guard / "source.go", [
        ("now time.Time, previous int64)", "now time.Time, previous int64, reason string)"),
        ('"TRG31 laboratory"', "reason"),
        ('if action == "renew" {', 'wasRenew:=action=="renew"\n if wasRenew {'),
        ("value, e := sign(seed,", """reason,e:=issueReason32(seed,wasRenew,action,prev)
            must(e)
            value, e := sign(seed,"""),
        ("action, time.Now(), prev.Statement.Version)", "action, time.Now(), prev.Statement.Version, reason)")])
    # Original tests run with the pinned sources before the 3.2 changes. Retain
    # their fixtures in the staged module to exercise exactly the same API.
    replace(guard / "guard_test.go", [
        ("sign(key.Seed(), img, state, time.Now(), 0)", 'sign(key.Seed(), img, state, time.Now(), 0, "fixture")'),
        ("time.Now().Add(time.Second).UnixNano())", 'time.Now().Add(time.Second).UnixNano(), "fixture")')])


if __name__ == "__main__":
    stage()

