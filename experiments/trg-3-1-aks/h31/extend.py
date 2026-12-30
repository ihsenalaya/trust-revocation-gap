"""ACR build only. Merge the pinned timeline instrumentation with TRG 3.1 audit."""
from pathlib import Path
import runpy
import sys
import shutil
import subprocess
from concurrent.futures import ThreadPoolExecutor
sys.path.insert(0,"/extension")
from fetch import fetch,require

m=Path("/multi")
base=Path("internal/controller")
root="experiments/trg-3-1-ebpf-enforcement/lecture/controller/"
pins={root+name:h for h,name in (r.split("  ") for r in (m/"build.sh").read_text().split("<<'PIN'\n")[1].split("\nPIN\n")[0].splitlines()) if name.startswith("controller/") for name in [name[11:]]}
with ThreadPoolExecutor(max_workers=4) as pool:
    sources=dict(pool.map(fetch,pins.items()))
patch=sources[root+"integration.patch"]
subprocess.run(["git","apply","--check","-"],input=patch,check=True)
subprocess.run(["git","apply","-"],input=patch,check=True)
for f,src in sources.items():
    if f.endswith(".go") and not f.endswith("_test.go"):
        with (base/Path(f).name).open("xb") as h:
            h.write(src)
for path in ("fleet","controller"):
    for f in (m/path).glob("*.go"):
        dest=Path("internal")/path/f.name
        dest.parent.mkdir(exist_ok=True)
        require(not dest.exists(),"collision")
        shutil.copyfile(f,dest)
# Include exactly the upstream controller overlay; admission generation is not needed.
hook=(m/"overlay.py").read_text()
start='inject(Path("cmd/trg31/guard.go"),'
require(hook.count(start)==1,"overlay")
exec(compile(hook.split(start)[0],str(m/"overlay.py"),"exec"))
# Multi-namespace restriction remains unchanged for every active enforcement mode.
# Only these audit namespaces admit disjoint ATA and Deployment names.
inject(Path("internal/fleet/plan.go"),[
 ("seen[digest] || seen[t.Namespace] ||", """seen[digest] || seen[t.Namespace] ||
  seen["ata/"+t.Namespace+"/"+t.Assessment] || seen["dep/"+t.Namespace+"/"+t.Workload] ||"""),
 ("seen[t.Namespace]=true", """seen["ata/"+t.Namespace+"/"+t.Assessment]=true
  seen["dep/"+t.Namespace+"/"+t.Workload]=true
  if p.Action!="audit" || p.Mode!=Native || len(p.Targets)!=12 ||
     (t.Namespace!="trg31-h31-u" && t.Namespace!="trg31-h31-a"){seen[t.Namespace]=true}""")
])
inject(base/"multibudget.go",[
 ('r.Header.Set("X-TRG-Request-ID",request)', '''collectorID := r.Header.Get("X-TRG-Request-ID")
 if collectorID==""{r.Header.Set("X-TRG-Request-ID",request)}'''),
 ('"request_id":request,"grant_ns"', '"request_id":request,"collector_id":collectorID,"grant_ns"'),
])
print("H31_OVERLAY",len(pins),flush=True)
