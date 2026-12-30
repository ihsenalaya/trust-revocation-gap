"""Assemble the pinned, unmodified 3.1 inputs into a NEW 3.2 Linux module."""
import argparse
from hashlib import sha256
from pathlib import Path
import subprocess

HERE = Path(__file__).resolve().parent
PARENT = "43d634712d43c98496d2c5de936039fbc6f59028"
MANIFEST = "ab1805ff64697c4d782206bfa5f1c3568e38ebadd961237dd87e6c110ff6cc73"
FENCE = "d566efa189eb866206d0148f6887dde636ae67c44009ef6b0464c52721b7f3b6"
DEFAULT = HERE.parents[1] / "trg-3-1-ebpf-enforcement/lecture"


def checked(path, expected=None):
    if not path.is_file() or path.is_symlink():
        raise ValueError(f"missing regular file {path.name}")
    raw = path.read_bytes().replace(b"\r\n", b"\n")
    if expected and sha256(raw).hexdigest() != expected:
        raise ValueError(f"input SHA256 mismatch {path.name}")
    return raw


def patch(path, changes):
    text = checked(path).decode()
    for before, after in changes:
        if text.count(before) != 1:
            raise ValueError(f"ambiguous patch {path.name} {before[:40]!r}")
        text = text.replace(before, after)
    path.write_bytes(text.encode())


def assemble(out, upstream=DEFAULT):
    out.mkdir(mode=0o700, parents=True, exist_ok=False)
    hashes = checked(upstream / "SHA256SUMS", MANIFEST).decode()
    agent = [s.split("  ", 1) for s in hashes.splitlines() if "  agent/" in s]
    if len(agent) != 14:
        raise ValueError("unexpected upstream agent inventory")
    for expected, src in agent:
        raw = checked(upstream / src, expected)
        if not src.endswith("README.md"):
            (out / Path(src).name).write_bytes(raw)
    for src in (HERE / "internal/track32").glob("*.go"):
        dest = out / "internal/track32" / src.name
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(checked(src))
    fence = out / "internal/fence32/fence.go"
    fence.parent.mkdir(parents=True)
    fence.write_bytes(checked(HERE.parent / "controller/fence32/fence.go", FENCE))
    for src in HERE.glob("agent32*.go"):
        (out / src.name).write_bytes(checked(src))
    patch(out / "kernel.go", [('bpffs + "/trg31"', 'bpffs + "/trg32"')])
    patch(out / "main.go", [
        ("type service struct {", "type service struct {\n proof *evidence"),
        ("return s.output.Encode(event)", "return s.emit32(q,l,event)"),
        ("""if old == next {
		return s.emit(q, old, 0, false, reason)
	}
	current, upper, e := q.replace(next)
	if e != nil {
		return e
	}
	return s.emit(q, current, upper, true, reason)""",
         """if old == next {
            if err:=s.emit(q,old,0,false,reason);err!=nil{
                if old.Grant!=0{return s.stopGrant(q,old)}
                return err
            }
            return nil
        }
        current,upper,e:=q.replace(next)
        if e!=nil{return s.stopGrant(q,next)}
        if e=s.emit(q,current,upper,true,reason);e!=nil{
            if current.Grant!=0{return s.stopGrant(q,current)}
            return e
        }
        return nil"""),
        ("ata, answer, e = s.api.decision(ctx)", "ata, answer, e = s.decision32(ctx)"),
        ("""if e = publish(s.marker, key, s.session); e != nil {
			return e
		}
		return s.emit(q, old, 0, false, "gate_deny")""",
         """if e=s.emit(q,old,0,false,"gate_deny");e!=nil{return e}
         return publish(s.marker,key,s.session)"""),
        ("""var ata assessment""", """var ata assessment
        var cutoff uint64"""),
        ("""return block("decision_unavailable")
		}
	}""", """return block("decision_unavailable")
        }
        cutoff,e=s.remember(answer,sample())
        if e!=nil{return block("decision_unavailable")}
    }"""),
        ("""if next.Grant != 1 {
		return s.apply(q, old, next, "denied")
	}""", """if next.Grant==1||next.Pending==1{
            if cutoff<=bootTime(){return block("decision_rejected")}
            next.Deadline=min(next.Deadline,cutoff)
        }
        if next.Grant!=1{
            e=s.apply(q,old,next,"denied")
            if answer.Data["state"]!="TRUSTED"{
                if err:=s.revokeAbsent(map[string]bool{key:true},"denied");err!=nil{return err}
            }
            return e
        }"""),
        ("""if e = s.revokeAbsent(nil, "startup"); e != nil {
		return e
	}
	defer s.revokeAbsent(nil, "shutdown")""",
         """s.proof,e=s.startEvidence()
        if e!=nil{
            // No unsigned receipt. Best effort emergency closure, including on
            // key or state loss. The kernel deadline remains independent.
            s.emergencyClose()
            return e
        }
        defer s.proof.lock.Close()
        defer s.emergencyClose()
        if e=s.revokeAbsent(nil,"startup");e!=nil{return e}
        defer s.revokeAbsent(nil,"shutdown")"""),
    ])
    patch(out / "guard.c", [
        ("d->grant==1 && d->child==socket_cgroup(skb) && boot_ns()<d->deadline",
         """d->parent!=d->child && d->pending==0 && d->grant==1 && d->issued &&
        d->expires>d->issued && d->expires-d->issued<=12000000000ULL &&
        d->requested && d->received>=d->requested && d->child==socket_cgroup(skb) &&
        time_valid(d)"""),
        ("INLINE int guard(", """INLINE int time_valid(const struct lease *d) {
    u64 now=boot_ns();
    return now<d->deadline && d->deadline-now<=d->expires-d->issued;
}
INLINE int guard("""),
    ])
    patch(out / "guard_test.c", [
        (".deadline=100,.generation=1", ".deadline=100,.generation=1,.issued=1,.expires=501,.requested=2,.received=3"),
        ("    assert(stats[0].passes==2 && stats[1].passes==2);\n    return 0;\n}", """    assert(stats[0].passes==2 && stats[1].passes==2);
    p.data[0]=0x45;
    state.grant=1;
    state.pending=1;
    assert(!trg31_ingress(&p) && !trg31_egress(&p));
    state.pending=0;
    state.parent=state.child;
    assert(!trg31_ingress(&p) && !trg31_egress(&p));
    state.parent=6;
    state.deadline=ticks+501;
    assert(!trg31_ingress(&p) && !trg31_egress(&p));
    state.deadline=ticks+500;
    assert(trg31_ingress(&p) && trg31_egress(&p));
    state.expires=state.issued+12000000001ULL;
    assert(!trg31_ingress(&p) && !trg31_egress(&p));
    state.expires=501;
    state.received=1;
    assert(!trg31_ingress(&p) && !trg31_egress(&p));
    state.received=3;
    state.grant=0;
    for(int i=0;i<2;++i){
        p.data[33]=i?2:0x18;
        assert(!trg31_ingress(&p) && !trg31_egress(&p));
    }
    return 0;
}"""),
    ])
    subprocess.run(["gofmt", "-w", "main.go"], check=True, cwd=out)
    files = sorted(p for p in out.rglob("*") if p.is_file())
    manifest = "".join(f"{sha256(p.read_bytes()).hexdigest()}  {p.relative_to(out).as_posix()}\n"
                       for p in files)
    (out / "SHA256SUMS").write_bytes(manifest.encode())
    print(f"parent={PARENT} module_sha256={sha256(manifest.encode()).hexdigest()}")


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("out", type=Path)
    cli.add_argument("--lecture", type=Path, default=DEFAULT)
    args = cli.parse_args()
    assemble(args.out, args.lecture)
