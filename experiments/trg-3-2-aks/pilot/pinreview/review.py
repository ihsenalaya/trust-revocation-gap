"""Offline-only inspection of a sealed native agent source tree. No API calls."""
from pathlib import Path
from hashlib import sha256
import sys

HERE=Path(__file__).resolve().parent
BASE="c0037ae75bd4c8b9ca79c17e8132bf623dfbb47aa7c91ab2035ee7033cb92ade"

def sources(parent):
    data={p.relative_to(parent).as_posix():p.read_bytes() for p in parent.rglob("*") if p.name in ("go.mod","go.sum") or
          (p.name.endswith(".go") and not p.name.endswith("_test.go"))}
    manifest="".join(f"{sha256(b).hexdigest()}  {name}\n" for name,b in sorted(data.items()))
    if sha256(manifest.encode()).hexdigest()!=BASE:raise ValueError("unapproved agent source")
    return data

def replace(old,a,b):
    if old.count(a)!=1:raise ValueError("unexpected source")
    return old.replace(a,b)

def readonly(parent):
    data=sources(parent)
    old=data["retire.go"].decode()
    text=old[:old.index("\t// Only the two detached, exact-tag links")]
    text=replace(text,'"path/filepath"','"errors"')
    text=replace(text,'\tif dead.Nlink != 0 {\n\t\tstage = "retire.cgroup_not_empty"',
                 '\tvar missing error\n\tif dead.Nlink != 0 {\n\t\tstage = "review.readdir"')
    text=replace(text,'''\t\tentries, e := cg.ReadDir(-1)
\t\tif e != nil {
\t\t\treturn e
\t\t}
\t\tif len(entries) != 0 {
\t\t\treturn reject
\t\t}
''','''\t\tentries, err := cg.ReadDir(-1)
        stage, missing = listing32(dead.Nlink, len(entries), err)
        if stage != "review.empty" && stage != "review.readdir_enoent" {
            return missing
        }
        // Diagnostic only. ENOENT never means a successful empty listing.
        if missing != nil { stage32(stage, missing) }
''')
    text=replace(text,'// A retained kernfs bind can keep st_nlink=2. Require the exact inode,\n\t// zero visible files, ENOENT on events and two proven detached links.',
                        '// Retain the native inode, event, lease, link and marker checks.')
    text=replace(text,'if dead.Ino != l.Parent || l.Grant != 0 && l.Deadline > bootTime() {',
                 'if !expired32(dead.Ino, l, bootTime()) {')
    text=replace(text,'stage = "retire.events"', 'stage = "review.events"')
    text+=r'''
    // Re-read against the same open objects. This cannot establish that
    // pathname-based deletion later would resolve to the same objects.
    stage = "review.changed"
    var final lease
    var again unix.Stat_t
    if unix.Fstat(int(cg.Fd()), &again) != nil || again.Dev!=dead.Dev || again.Ino!=dead.Ino ||
       again.Nlink!=dead.Nlink || q.policy.Lookup(uint32(0), &final)!=nil || final!=l ||
       q.validate(0)!=nil || ctx.Err()!=nil { return reject }
    stage, checkErr32 = retained32(missing)
    return checkErr32
}

func listing32(links uint64, entries int, err error) (string,error) {
    if links!=2 { return "review.links", reject }
    if err!=nil {
        var path *os.PathError
        if entries==0 && errors.As(err,&path) && path.Op=="readdirent" && errors.Is(err,unix.ENOENT) {
            return "review.readdir_enoent",err
        }
        return "review.readdir_error",err
    }
    if entries!=0 { return "review.not_empty",reject }
    return "review.empty",nil
}

func expired32(inode uint64,l lease,boot uint64) bool {
    return inode!=0 && inode==l.Parent && l.Pending==0 &&
        (l.Grant==0 || l.Grant==1 && l.Deadline!=0 && l.Deadline<=boot)
}

func retained32(missing error)(string,error){
    if missing!=nil { return "review.retained_unreadable",missing }
    return "review.retained",reject
}
'''
    for term in ("Unlink","Remove(","Rmdir","Detach(","Pin(",".Update(",".Delete(",".Write(","Sync()"):
        if term in text: raise ValueError("mutating operation")
    for term in ("emptyEvidence(ns, key", "acquireMode(s.spec, s.cfg, key, true, true)",
                 "exactPins32(entries)", "q.validate(0)", "openBelow(root, key", "err != unix.ENOENT"):
        if text.count(term)!=1:raise ValueError("guard")
    data["retire.go"]=text.encode()
    return data

if __name__=="__main__":
    # No release mode or executable artifact.
    src=readonly(Path(sys.argv[1]))
    print("review source sha256",sha256(src["retire.go"]).hexdigest())
