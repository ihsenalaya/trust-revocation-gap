"""Applied only to the disposable stage, after the signed-decision 3.2 tests."""
from hashlib import sha256
from pathlib import Path
import json
import sys

HERE=Path(__file__).resolve().parent
PLAN="e90fc016e7d5d023dc1eb3239f4423328d1bdff219cf40682f1d72a16422bf9c"
BASE={
    "build.sh":"dfe87b1f6a408a7126a718cece307b190ef1fbb9106f39ac41f94e9039889a87",
    "overlay.py":"9266a926aba9f3c5483734a5f5b8c95ac7ec3b2c7bb4b19913d4f13c7a1c0f53",
    "state32.go":"7b052950192925dc2fe302a8d3af4e7403f40e7ad5b7848807ca1fd55413c6ee",
}


def pinned(path,want):
    value=path.read_bytes()
    if sha256(value).hexdigest()!=want:
        raise ValueError("unapproved "+path.name)
    return value.decode("utf8")


def replace(text,a,b):
    if text.count(a)!=1:
        raise ValueError("staging drift at "+a[:48])
    return text.replace(a,b)


def assignments():
    raw=pinned(HERE.parent/"http_plan.json",PLAN)
    rows=json.loads(raw)["positions"]
    if len(rows)!=16 or len({x["id"] for x in rows})!=16:
        raise ValueError("position collision")
    table="package controller\nvar nvEngines=map[string]string{\n"
    for r in rows:
        table+='    "%s":"%s",\n'%(r["id"],r["arm"])
    return table+"}\n"


def adapt(root):
    if not (root/".private-stage").is_file() or root in HERE.parents:
        raise ValueError("disposable stage only")
    p=root/"internal/controller"
    src=p/"trg31.go"
    ctrl=src.read_text()
    ctrl=replace(ctrl,"return mgr.Add(manager.RunnableFunc(c.run))",
                 "if e:=c.nvScope();e!=nil{return e}\n return mgr.Add(manager.RunnableFunc(c.run))")
    ctrl=replace(ctrl,"func (c *control31) step(ctx context.Context) error {",
                 "func (c *control31) step(ctx context.Context) error {\n if e:=c.nvScope();e!=nil{return e}")
    ctrl=replace(ctrl,"rebound, err := c.recover32(ctx, &f)",
                 "if e:=c.nvSubject(&f);e!=nil{return e}\n rebound, err := c.recover32(ctx, &f)")
    ctrl=replace(ctrl,'op := "applied"','op := "pending"\n if x.State==v.TrustStateTrusted {op="applied"}')
    ctrl=replace(ctrl,'Reason: "APIReconciliation"','Reason: "DecisionPublicationOnly"')
    effects=p/"trg31_effects.go"
    old=effects.read_text()
    start=old.index("func (c *control31) enforce(")
    end=old.index("func (c *control31) evict(",start)
    body=old[start:end]
    tail=body[body.index("npErr := c.network("):]
    if not all(tail.count(x)==1 for x in ("c.network(","c.ciliumPolicy(","c.evict(","return errors.Join(")):
        raise ValueError("action drift")
    body=replace(body,tail,"return c.nvDecision(f,pods)\n}\n")
    if any(x in body for x in ("c.network(","c.ciliumPolicy(","c.evict(","c.Create(","c.Update(","c.Delete(","c.Patch(")):
        raise ValueError("additional actuator")
    effects.write_text(old[:start]+body+old[end:])
    src.write_text(ctrl)
    for name in ("decision.go","decision_test.go","positions.go"):
        data=assignments() if name=="positions.go" else (HERE/name).read_text()
        with (p/("nv32_"+name)).open("x") as out:
            out.write(data)
    # Copy just the existing fixtures, with HTTP-scoped identities. Do not edit
    # their original definitions, tests, signature helpers or API interceptors.
    old=(p/"trg31_test.go").read_text()
    f=old[old.index("func new31("):old.index("func TestTRG31Lease(")]
    for a,b in (("func new31(","func nvBase("),('ns: "lab"','ns: "trg31-hc-a"'),
                ('backend: "B"','backend: "C"'),("OnRevoked: v.ActionEvict","OnRevoked: v.ActionQuarantine")):
        f=replace(f,a,b)
    # Put the copied helper into a fresh file with its own narrow import list.
    imports="""package controller
import(
 "context"; "crypto/ed25519"; "encoding/base64"; "bytes"; "strings"; "testing"; "time"
 v "github.com/ihsenalaya/trust-revocation-gap/operator/api/v1alpha1"
 apps "k8s.io/api/apps/v1"; core "k8s.io/api/core/v1"
 ae "k8s.io/apimachinery/pkg/api/errors"; m "k8s.io/apimachinery/pkg/apis/meta/v1"
 "k8s.io/apimachinery/pkg/runtime"; "k8s.io/apimachinery/pkg/runtime/schema"; "k8s.io/apimachinery/pkg/types"
 "k8s.io/client-go/kubernetes/scheme"; "sigs.k8s.io/controller-runtime/pkg/client"
 "sigs.k8s.io/controller-runtime/pkg/client/fake"; "sigs.k8s.io/controller-runtime/pkg/client/interceptor"
)
"""
    with (p/"nv32_base_test.go").open("x") as out:
        out.write(imports+f)


if __name__=="__main__":
    if sys.argv[1:]!=["stage"]: raise SystemExit("use build.py")
    adapt(Path.cwd())
