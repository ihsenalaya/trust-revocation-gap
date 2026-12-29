"""Relecture binaire des fichiers du périmètre antérieur. Aucune sortie nominative."""
import os,hashlib,collections,json,subprocess
from datetime import datetime,timezone
from pathlib import Path
A=Path(__file__).resolve().parents[1]
R=Path(os.environ['R'])
repo=Path(os.environ['REPO'])
data=json.loads((R/'inventory/after-private.json').read_bytes())
old=json.loads((R/'inventory/before-private.json').read_bytes())
assert old['files']==data['files']
roots=dict(repo=repo,december=Path(os.environ['SOURCE']),published=Path(os.environ['HIST'])/os.environ['SUB'],backup=repo.parent/'trust-revocation-gap-manuscript-backup-20260927',archive=repo.parents[2]/'Downloads')
ok=collections.Counter();drift=collections.Counter();missing=collections.Counter()
for name,h in data['files'].items():
    category,rel=name.split('/',1)
    f=roots[category]/rel
    if not f.is_file() or f.is_symlink():missing[category]+=1;continue
    with f.open('rb') as fd:match=hashlib.file_digest(fd,'sha256').hexdigest()==h
    (ok if match else drift)[category]+=1
stat=subprocess.check_output(['git','--no-optional-locks','-C',str(repo),'status','--porcelain=v2','--branch','-uall'],env={**os.environ,'GIT_OPTIONAL_LOCKS':'0'}).decode()
out=dict(utc=datetime.now(timezone.utc).isoformat(),compared_to='2.0 before-private and after-private (frozen scope)',ok=ok,changed=drift,unavailable=missing,git_matches=stat==data['git'],total=len(data['files']))
print(out)
with (A/'export/protected.json').open('x')as f:json.dump(out,f,indent=2)
if drift or missing or not out['git_matches']:raise SystemExit(2)
