"""Independent, read-only replay on top of two frozen AKS readers.

reader(aks_root, operator_sha, image_digest).verify(left, right, unit)
or .audit(read, rank, attempt, expected). left/right: dict[file, bytes].
No round-trips to AKS. Both external pins must come from the ACR build.
"""
import hashlib
from pathlib import Path
import runpy
import types

HERE=Path(__file__).resolve().parent
PARENT="ae24b978a6e2d15d95963a03044f1e33a593e9a37e4df206a205b98b4a7b2d42"
BINARY="312c5427903c5733e4c2fb5e5dca2b21068f1da258717305ac69489c45bbba80"
IMAGE="sha256:59baff2711820b22957948b7f4375a2c38741a805ac7f6118d1d928568307441"
PINS={
    "mount32.py":"2cb7efa00e8ce26e2fc3a8e57f3c1de6822e7e51e1b7919accf8079264abc645",
    "wave.py":"9370f72686f8e86ca6c516f14681ec9003d85b23628f07956b0360ee37051e48",
    "evaluate.py":"acfd23090025fe5c747e3069b26c22655f57a4967fe0b8ecb6d46cb11cdb3ff7",
    "lease.py":"4cd7db0c683e39a4eae7bcb54faa7098150ac734cc44e94c8143e5725aa2f89e",
    "dual.py":"537f32d620300c12bb1d378822e12acb1c407a9c698e4b8177b4ed4d7f9e5bb0",
    "reference/p3v2/audit.py":"d39b17dde768b9f04c116a66295c079602ded3d3f8486bd035bb39d9c5267085",
    "reference/p3fix/audit.py":"285a636c5455a1c90135ca2d9d1f21f69f811fa9194563d403f3499b80a4b960",
}


def pinned(path, digest):
    raw=path.read_bytes()
    if hashlib.sha256(raw).hexdigest()!=digest:
        raise ValueError("unapproved_reader")
    return raw.decode("utf8")


def summary(receipt):
    """Convergence is distinct from resolution inside one dispatch."""
    if not receipt["scientific_replay"] or not receipt["verified_backup"]:
        raise ValueError("not_replayed")
    complete=(receipt["size"]==receipt["final_channel_applied"]==receipt["valid_at_barrier"]==
              receipt["by_horizon"]["60"]==80 and receipt["stable"] and receipt["status"]=="ok")
    receipt.update(convergence_complete=complete,
                   accepted_without_named_absence=receipt["initial_201"]-receipt["initial_201_confirmed"],
                   operations_fully_confirmed=complete and receipt["initial_201"]==receipt["initial_201_confirmed"]
                   and receipt["unresolved_conflict_calls"]==0 and not receipt["observed_replacements_on_recheck"])
    return receipt


def reader(aks_root,operator_sha=BINARY,image_digest=IMAGE):
    if operator_sha!=BINARY or image_digest!=IMAGE:
        raise ValueError("build_pins")
    src=Path(aks_root).resolve()/"direct88/p3conflict/audit.py"
    s=pinned(src,PARENT)
    mount=HERE/"mount32.py"
    pinned(mount,PINS["mount32.py"])
    m=types.ModuleType("pg_reader")
    m.__file__=str(src)
    m.PC_BINARY=operator_sha
    m.PC_IMAGE=image_digest
    m.PC_MODULES=dict(PINS)
    m.REF=runpy.run_path(str(mount))["PINS"]
    m.summary=summary
    s=s[:s.index("PRIOR=")]+s[s.index('NS="/namespaces/'):]
    s=s[:s.index("def _scope")]+'''def _scope(receipt,opening):
    ref=REF.get(receipt["rank"])
    check(ref and receipt["id"]==ref[0] and receipt["previous_sha256"]==ref[1] and
        all(opening["pins"]["modules"].get(k)==v for k,v in PC_MODULES.items()),"control_pin")
    receipt.update(additional_primary_units=0,control="P3-32",linux_exit_proven=False,
         profile="AKS-3.2-P3-B-v1",previous_applied=ref[2],operator_sha256=PC_BINARY,image_digest=PC_IMAGE)


'''+s[s.index("def _transport"):]
    for old,new in [
        ("d88p3conflict","d32p3"),("pc-{rank:","pg-{rank:"),
        ('"rank==2"','"rank in (13,15,17,20)"'),
        ("AKS-3.1-multi-B-P3Conflict-v1","AKS-3.2-P3-B-v1"),
        ('/pc-02-[0-7]', '/pg-(?:13|15|17|20)-[0-7]'),
        ('n="pc-02-%02d"%dispatch[req]["slot"]','n=next(iter(verified))[:5]+"-%02d"%dispatch[req]["slot"]'),
        ('POD+"/pc-02-"','POD+"/pg-"'),
        ('''            check(last in ("post","fence") and codes[0] in (404,409) and
                  x["pass"]==len(reads)+1<=3 and type(x["absent"]) is bool,"get_order")''',
         '''            if codes[0]==201:
                check(last in ("post","get") and not direct and not replaced and
                      (not reads or reads[-1]["result"]=="ok") and
                      x["pass"]==len(reads)+1<=5 and type(x["absent"]) is bool,"accepted_read_order")
            else:
                check(last in ("post","fence") and codes[0] in (404,409) and
                      x["pass"]==len(reads)+1<=3 and type(x["absent"]) is bool,"get_order")'''),
        ('if codes[0] in (404,409):check(bool(reads)','if codes[0] in (201,404,409):check(bool(reads)'),
        ('(200<=codes[0]<300 and first["result"]=="ok")',
         '(codes[0]==201 and first["result"]=="ok" and direct==1 and reads[-1]["absent"] and not replaced)'),
        ('        if codes[0]==409:', '''        if codes[0]==201:
            counters["initial_201"]+=1
            counters["initial_201_confirmed"]+=int(trace["direct_404"]==1)
            counters["initial_201_applied_at_end"]+=int(verified[n]["channel_applied"])
            counters["initial_201_gets"]+=trace["gets"]
        if codes[0]==409:
            counters["initial_409"]+=1
            counters["initial_409_applied_at_end"]+=int(verified[n]["channel_applied"])
            counters["second_201"]+=int(len(codes)==2 and codes[-1]==201)'''),
        ('"direct_404","fences","resolved_conflict_calls"', '''"direct_404","fences","resolved_conflict_calls",
            "initial_201","initial_201_confirmed","initial_201_applied_at_end","initial_201_gets",
            "initial_409","initial_409_applied_at_end","second_201"'''),
        (r'receipt.update(_control(files,initial,ch0,ch1,streams,verified))\n    return receipt',
         r'receipt.update(_control(files,initial,ch0,ch1,streams,verified))\n    return summary(receipt)'),
    ]:
        if s.count(old)!=1:
            raise ValueError("reader drift "+old[:44])
        s=s.replace(old,new)
    exec(compile(s,"p3-32-audit","exec"),m.__dict__)
    return m
