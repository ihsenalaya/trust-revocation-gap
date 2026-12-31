"""Replay the agent recipe from a fresh Linux context, without fetching or loading BPF."""
from pathlib import Path
import argparse, hashlib, subprocess, sys, os
HERE=Path(__file__).resolve().parent
cli=argparse.ArgumentParser()
cli.add_argument('context',type=Path)
cli.add_argument('work',type=Path)
args=cli.parse_args()
ctx=args.context.resolve()
dest=args.work.resolve()
if not dest.is_relative_to(HERE/'.local') or dest.exists():raise ValueError('fresh private worktree only')
digest=hashlib.sha256()
for f in sorted(ctx.rglob('*'),key=lambda f:f.relative_to(ctx).as_posix()):
    if f.is_symlink():raise ValueError('link')
    if f.is_file():
        digest.update((hashlib.sha256(f.read_bytes()).hexdigest()+'  '+f.relative_to(ctx).as_posix()+'\n').encode())
if digest.hexdigest()!='3551a967ea94007c58c44a746436ead36599b7427f4a4d3f3f7803718c3e0086':
    raise ValueError('coherence context drift')
lab=ctx/'src/trg-3-2-aks'
os.environ.update(GOENV='off',GOTOOLCHAIN='local',GOPROXY='off',GOSUMDB='off',GOWORK='off',
                  GOOS='linux',GOARCH='amd64',CGO_ENABLED='0',TRG32_JOURNAL_NAME='trg32-pilot-c-18')
for line in (ctx/'SHA256SUMS').read_text().splitlines():
    digest,name=line.split('  ',1)
    if hashlib.sha256((ctx/name).read_bytes()).hexdigest()!=digest:raise ValueError('input drift')
def run(*a):
    subprocess.run(a,cwd=dest if dest.exists() else HERE,check=True)
run(sys.executable,'-I','-B',lab/'agent/assemble.py',dest)
for line in (ctx/'compile.sh').read_text().split('  cd agent32\n',1)[1].split('  "$CLANG" --version')[0].splitlines():
    cmd=line.strip().split()
    if not cmd:continue
    if cmd[0]=='python3':
        script=cmd[3].strip('"').replace('$lab',str(lab))
        run(sys.executable,'-I','-B',script,*cmd[4:])
        if os.name=='nt':
            for src in dest.glob('*.go'):
                raw=src.read_bytes()
                if b'\r\n' in raw:src.write_bytes(raw.replace(b'\r\n',b'\n'))
    elif cmd[0]=='gofmt':
        run('gofmt','-w',*(f.name for pat in cmd[2:] for f in dest.glob(pat)))
    elif cmd[0]=='echo':
        digest=line.split("'")[1].split()[0]
        if hashlib.sha256((dest/'SHA256SUMS').read_bytes()).hexdigest()!=digest:raise ValueError('module drift')
    elif cmd[0]!='sha256sum':raise ValueError('stage drift')
run('go','test','-c','-mod=readonly','-buildvcs=false','-o','agent.test','.')
if os.name=='nt':
    run('wsl.exe','--','env','TRG32_JOURNAL_NAME=trg32-pilot-c-18','./agent.test','-test.count=3')
else:
    run('./agent.test','-test.count=3')
