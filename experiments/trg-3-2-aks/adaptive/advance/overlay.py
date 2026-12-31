"""Apply E to an isolated, authenticated D tree only. No data input."""
from pathlib import Path
import hashlib

HERE=Path(__file__).resolve().parent

def once(text, key, new):
    if text.count(key)!=1:
        raise ValueError(f"unexpected D source: {key}")
    return text.replace(key,new)

def overlay():
    dest=Path("internal/fleet")
    old=(dest/"limits.go").read_bytes()
    if hashlib.sha256(old).hexdigest()!="835a8ef99940db4f88f0f4f23d7be4a4f3353bdc026286396903b7d5d2893242":
        raise ValueError("unexpected D limits")
    limits=old.decode()
    for a,b in (("4350, 4300","4460, 4300"),("6750, 6700","6840, 6700"),
                ("5750, 5560","5570, 5560"),("8750, 8600","8610, 8600")):
        limits=once(limits,a,b)
    queue=(dest/"queue.go").read_bytes().decode()
    queue=once(queue," protectOverdue bool"," protectOverdue bool\n advance88 bool")
    queue=once(queue," q:=&Queue{startBased:"," q:=&Queue{advance88:p.capped88,startBased:")
    queue=once(queue," aged:=now.Sub(a.due)", """ // In the capped single-worker audit only, next freshness deadlines
 // share the same tau. For jobs already eligible, prefer the earliest
 // previous dispatch + tau. Leave the startup and overdue guard above
 // intact. Never release a busy or backoff job or touch its due time.
 if q.advance88 && !a.start.Equal(b.start) {return a.start.Before(b.start)}
 aged:=now.Sub(a.due)""")
    with (dest/"advance_test.go").open("xb") as f:
        f.write((HERE/"advance_test.go").read_bytes())
    # Same signed fixture as B, this time explicitly through the E guard.
    signed=Path("internal/controller/adaptive88_test.go").read_bytes().decode()
    signed=once(signed,"TestAdaptive88CheckedInterval","TestAdaptive88ECheckedInterval")
    signed=once(signed,"x := p.Targets[i]",'if ns=="trg31-hc-a" {p,e=p.Capped88(1); must31(t,e)}; x := p.Targets[i]')
    with Path("internal/controller/signed_e_test.go").open("xb") as f:
        f.write(signed.encode())
    (dest/"limits.go").write_bytes(limits.encode())
    (dest/"queue.go").write_bytes(queue.encode())

if __name__=="__main__":
    overlay()
