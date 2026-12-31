"""Node B needs its own pinned plan. Leave the failed preparation intact."""
import sys, hashlib, json
from pathlib import Path
def sha(f):
    return hashlib.sha256(f.read_bytes()).hexdigest()
A="52d894ba5c19430f734f7e3556edcfaae2d2400392b6eb0e5e9b61bb67b0dd21"
B="de4cc3923a9723be230f7af9b0eb7d0584383ab2d167f44c0b45ba7901a9f3b2"
def check(ok):
    if not ok: raise ValueError("C12 preparation mismatch")
def fix(d):
    old=d/'log-drive'
    plan=d.parent/'trg32-pilot-c-09-run'/'plan.py'
    check(d.name=='trg32-pilot-c-12-run' and sha(plan)==B)
    check(sha(old/'capture.tar')=='27da5d4e20cb775a1dedccd23cdd5e627b4e589535013d52a6041690cec9a6ef')
    check(json.loads((old/'driver.json').read_bytes())==dict(run='trg32-pilot-c-09',stage='prepare',exit=1))
    check((old/'plan.json').read_bytes()==b'' and not (d/'log-drive-b').exists())
    driver=d/'drive.sh'
    check(sha(driver)=='15b1749d6cf15a223236b69a3b527563a2e2938cf9aae38af444a3db658cb0a0')
    src=d/'Steps12.ps1'
    check(sha(src)=='c14621ed862e23bd2786c20dfe1770b87df272fc041586405f3a9cfc2bc59414')
    text=src.read_text()
    check(text.count(A)==1 and text.count("'log-drive'")==1 and driver.read_text().count(B)==1)
    text=text.replace(A,B).replace("'log-drive'","'log-drive-b'")
    oldpath="Join-Path (Split-Path -Parent $root) 'trg-3-1-ebpf-enforcement/lecture/verifier/plan.py'"
    check(text.count(oldpath)==1)
    text=text.replace(oldpath,"Join-Path (Split-Path -Parent $d) 'trg32-pilot-c-09-run/plan.py'")
    out=d/'Steps12b.ps1'
    with out.open("xb") as f: f.write(text.encode())
    print(sha(out))
if __name__=="__main__":fix(Path(sys.argv[1]))
