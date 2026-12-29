"""Compare two immutable snapshots outside the worktree and verify coverage."""
from pathlib import Path
import sys,json,hashlib,subprocess
ITEMS=['status','index','index.patch.sha','work.patch.sha','parent.tree']
def sha(b):return hashlib.sha256(b).hexdigest()
def snapshot(repo,base,output):
    output.mkdir()
    def git(root,*args):
        return subprocess.check_output(['git','-C',root,'--no-optional-locks',*args])
    values=(git(repo,'status','--porcelain=v2','--branch','-uall'),git(repo,'ls-files','-s','-z'),
            git(repo,'diff','--cached','--no-ext-diff','--binary'),git(repo,'diff','--no-ext-diff','--binary'),
            git(base,'ls-tree','-r','43d634712d43c98496d2c5de936039fbc6f59028'))
    for k,b in zip(ITEMS,values):
        (output/k).write_bytes(b if k=='status' else (sha(b)+'  -\n').encode())
def inventory(output,private_roots,before,after):
    """Use only the original local inventory. No path or hash is rebaselined."""
    import datetime,collections
    roots=json.loads(private_roots.read_bytes())
    original=json.loads(before.read_bytes())
    mirror=json.loads(after.read_bytes())
    if original['files']!=mirror['files']or len(original['files'])!=8206:raise ValueError('baseline')
    ok=collections.Counter()
    for name,h in original['files'].items():
        group,rel=name.split('/',1)
        home=Path(roots[group]).resolve(strict=True)
        f=home/rel
        if not f.is_file()or f.is_symlink()or not f.resolve().is_relative_to(home):raise ValueError('unavailable')
        with f.open('rb') as fd:
            if hashlib.file_digest(fd,'sha256').hexdigest()!=h:raise ValueError('protected file changed')
        ok[group]+=1
    st=(output/'status').read_text()
    if st!=mirror['git']:raise ValueError('status changed')
    report=dict(total=sum(ok.values()),ok=ok,changed={},unavailable={},git_matches=True,
                utc=datetime.datetime.now(datetime.timezone.utc).isoformat())
    with (output/'protected-after.json').open('x')as f:json.dump(report,f)
def compare(a,b):
    if any((a/k).read_bytes()!=(b/k).read_bytes()for k in ITEMS):raise ValueError('worktree/index/tree changed')
    pre,post=[json.loads((x/'protected-after.json').read_bytes())for x in [a,b]]
    for x in (pre,post):
        if not (x['total']==sum(x['ok'].values())==8206 and x['git_matches'] and x['changed']==x['unavailable']=={}):
            raise ValueError('protected file discrepancy')
    if pre['ok']!=post['ok'] or pre['utc']>=post['utc']:raise ValueError('scope or time')
    return dict(pre=pre,post=post,equal=True,hashes={k:sha((a/k).read_bytes())if k=='status'else(a/k).read_text().split()[0]for k in ITEMS})
if __name__=='__main__':
    args=list(map(Path,sys.argv[2:]))
    if sys.argv[1]=='capture':snapshot(*args)
    elif sys.argv[1]=='inventory':inventory(*args)
    elif sys.argv[1]=='compare':print(json.dumps(compare(*args),indent=2))
    else:raise SystemExit(64)
