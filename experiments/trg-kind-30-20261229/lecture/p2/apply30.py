"""Materialize a source-only branch from the public 2.5 export. No lab import."""
from pathlib import Path
import argparse
import difflib
import hashlib
import shutil
import subprocess

HERE = Path(__file__).resolve().parent
PINS = {
    "p2_live.py":"8de281463b4b059d2065d83525c0285a553dd83b62785467d473557e68176f50",
    "p2_replay.py":"39bf91427dfb7b8b4651b9f1b69fffe4cb71391457359bc8a3a57c253908f7e7",
    "watch25.py":"18f4a2270d23026a222ffaedc72cbcfbfd5adea4cd1fbc905a4d862f2db953c3",
    "gate24.py":"c8b499621d31ccc0b7aafb288ee3aa7d50b3920bfd8bcf052240330b7d7831cf",
    "lab.py":"ba7ac0daa947b02f6d8f96254e6cb53c7e90a739a58431cff071577023cfd85c",
}


def source(public):
    src = public/"phase"/"acquisition"/"continuation"/"src"
    code = {}
    for name,pin in PINS.items():
        raw = (src/name).read_bytes()
        if hashlib.sha256(raw).hexdigest() != pin:
            raise ValueError("wrong 2.5 source")
        code[name] = raw.decode()
    return code


def replace(text, old, new):
    if text.count(old)!=1:
        raise ValueError("missing or ambiguous patch site")
    return text.replace(old, new)


def edited(code):
    out = code.copy()
    name = "p2_live.py"
    live = code[name]
    start = live.index("def logs(")
    stop = live.index("def wait_ready(",start)
    live = live[:start]+'''def logs(ns, ids, directory, stage):
    require(tuple(offline.ROLES)==probe_archive.ROLES, "role drift")
    return probe_archive.collect(directory,stage,probe_archive.http_source(ns,ids))


'''+live[stop:]
    for old,new in [
        ("from . import watch25", "from . import watch25, probe_archive"),
        ("def trigger(srv, meta, initial, params):","def trigger(srv, meta, initial, params, directory):"),
        ("logs(ns,initial[\"identities\"]).values()", "logs(ns,initial[\"identities\"],directory,\"baseline\").values()"),
        ("trigger(srv,meta,initial,params)", "trigger(srv,meta,initial,params,directory)"),
        ("logs(ns,initial[\"identities\"]).items()", "logs(ns,initial[\"identities\"],directory,\"final\").items()"),
        ('    data["watch_proof"]=', '    data["probe_archive"]=probe_archive.verify(directory)\n    data["watch_proof"]='),
    ]:
        live = replace(live, old, new)
    out[name]=live
    out["p2_replay.py"]=replace(code["p2_replay.py"],
        "    rows = [r for role_name in ROLES",
        '''    from . import probe_archive
    require(probe_archive.verify(path)==data["probe_archive"],"probe archive mismatch")
    rows = [r for role_name in ROLES''')
    out["probe_archive.py"]=(HERE/"probe_archive.py").read_text()
    return out


def patch(code, out):
    return "".join(line for name in sorted(out) for line in difflib.unified_diff(
        code.get(name,"").splitlines(True),out[name].splitlines(True),
        "a/"+name if name in code else "/dev/null", "b/"+name))


def materialize(public, dest):
    code = source(public)
    out = edited(code)
    text = patch(code, out)
    if (HERE/"archive.patch").read_bytes() != text.encode():
        raise ValueError("different patch")
    dest.mkdir(mode=0o700, exist_ok=False)
    for name,src in code.items():
        (dest/name).write_text(src)
    exe = shutil.which("patch")
    if not exe:
        raise RuntimeError("GNU patch required")
    for mode in (["--dry-run"], []):
        subprocess.run([exe, "--batch", "--fuzz=0","-s", "-p1", *mode],
                       cwd=dest, input=text.encode(), check=True)
    for name, expected in out.items():
        if (dest/name).read_text()!=expected:
            raise ValueError("different patched content")
        compile(expected,name,"exec")


if __name__=="__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("public25", type=Path)
    ap.add_argument("new_source_copy", type=Path)
    args = ap.parse_args()
    materialize(args.public25, args.new_source_copy)
    print("2.5 + archive · patch OK")
