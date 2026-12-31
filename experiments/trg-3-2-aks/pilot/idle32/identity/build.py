"""Scope the pinned R3 contexts to two fixed idle runs. No network."""
import argparse, hashlib, os, sys
from pathlib import Path
HERE=Path(__file__).resolve().parent
PILOT=HERE.parents[1]
PINS={'control':'bc7ed95d76f923db7e99c546a03624caaa34abb641d9a666d59bf8b6c0536a5d',
      'agent':'93ed754b0c19747695a264a626c5d408fd9843b68caed237771b4679a990ef6c',
      'observer':'1304f706a11bb7481edd2f5005986c9db171eda25c12cd0cc33d42fcbb99fea4'}
NAMES=('trg31-anchor','trg31-decision','trg31-probes','trustgap-controlled-evidence')
CHOICE='''
import "os"
func suffixIdle32(journal string) string {
 switch journal {
 case "trg32-pilot-c-14": return "-i14"
 case "trg32-pilot-c-15": return "-i15"
 default: panic("unbound journal")
 }
}
var idleSuffix32 = suffixIdle32(os.Getenv("TRG32_JOURNAL_NAME"))
'''
TEST='''
import "testing"
func TestTRG32IdleNames(t *testing.T) {
 if suffixIdle32("trg32-pilot-c-14")!="-i14" || suffixIdle32("trg32-pilot-c-15")!="-i15" { t.Fatal("wrong mapping") }
 for _, bad:=range []string{"","trg32-pilot-c-02","trg32-pilot-c-09","trg32-pilot-c-14x"} {
    func(){defer func(){if recover()==nil {t.Fatal("old name accepted")}}(); suffixIdle32(bad)}()
 }
}
'''

def need(ok,why):
    if not ok: raise ValueError(why)


def once(b,x,y):
    need(b.count(x)==1,'unexpected source shape')
    return b.replace(x,y)


def stage(role):
    need(Path(__file__).name=='scope_idle32.py','disposable module only')
    if role=='control':
        need(Path('.private-stage').is_file(), 'control stage')
        packages={'internal/controller':'controller','cmd/trg32':'main'}
        expected={'internal/controller/trg31.go','cmd/trg32/guard.go','cmd/trg32/guard_test.go',
                  'internal/controller/artifacttrustassessment_controller.go'}
    else:
        need(role=='agent' and Path('guard.c').is_file(),'agent stage')
        packages={'.':'main'}
        expected={'api.go','agent_test.go','agent32_test.go','pilot32renew.go','pilot32renew_test.go',
                  'pilot32renew3.go','pilot32renew3_test.go'}
    touched=set()
    for folder,pkg in packages.items():
        d=Path(folder)
        for f in d.glob('*.go'):
            text=f.read_text()
            if not any(n in text for n in NAMES): continue
            need(f.as_posix() in expected,'unexpected object name in '+f.name)
            if f.name=='trg31.go':
                text=once(text,'const (\n\ttarget31','var (\n\ttarget31')
                text=once(text,'\tlease31   = 12 * time.Second',')\nconst (\n\tlease31   = 12 * time.Second')
            if f.name=='artifacttrustassessment_controller.go':
                text=once(text,'const ControlledEvidenceConfigMap','var ControlledEvidenceConfigMap')
            for n in NAMES:
                need(text.count(n)==text.count(n+'"'),'non literal object name')
                text=text.replace(n+'"',n+'" + idleSuffix32')
            f.write_text(text)
            touched.add(f.as_posix())
        for name,src in (('scope_idle32.go',CHOICE),('scope_idle32_test.go',TEST)):
            with (d/name).open('x') as out:
                out.write('package '+pkg+'\n'+src)
    need(touched==expected,'unexpected consumed object paths')


def sha(b):
    return hashlib.sha256(b).hexdigest()


def sums(files):
    return ''.join(f'{sha(v)}  {k}\n' for k,v in sorted(files.items())).encode('ascii')


def project(src,kind):
    need(src.is_dir() and not src.is_symlink(),'context missing')
    rows={}
    for path in src.rglob('*'):
        need(not path.is_symlink(),'unexpected link')
        if path.is_file(): rows[path.relative_to(src).as_posix()]=path.read_bytes()
    need(sha(sums(rows))==PINS[kind],'unexpected context '+kind)
    if kind=='observer':
        base=rows['observer.py']
        observer=once(base,b"'configmaps','trg31-decision'",
                      b"'configmaps',{'trg32-pilot-c-14':'trg31-decision-i14','trg32-pilot-c-15':'trg31-decision-i15'}[p['run']]")
        rows['observer.py']=observer
        rows['Dockerfile']=once(rows['Dockerfile'],sha(base).encode(),sha(observer).encode())
        return rows
    rows['src/trg-3-2-aks/pilot/scope_idle32.py']=Path(__file__).read_bytes().replace(b'\r\n',b'\n')
    recipe=rows['compile.sh'].decode()
    recipe=once(recipe,'umask 077','umask 077\nexport TRG32_JOURNAL_NAME=trg32-pilot-c-14')
    if kind=='control':
        marker='python3 -I -B "$here/../pilot/renewal3/renewal3.py" control'
        recipe=once(recipe,marker, marker+r'\npython3 -I -B "$here/../pilot/scope_idle32.py" control')
    else:
        recipe=once(recipe,'  "$CLANG" --version','  python3 -I -B "$lab/pilot/scope_idle32.py" agent\n  gofmt -w scope_idle32*.go api.go pilot32renew*.go\n  "$CLANG" --version')
    rows['compile.sh']=recipe.encode()
    rows['SHA256SUMS']=sums({k:v for k,v in rows.items() if k not in ('Dockerfile','SHA256SUMS')})
    return rows


def contexts(root):
    for k in PINS:
        p=root/'acr-probe32-01' if k=='observer' else PILOT/'renewal3/.local/ctx01/A'/k
        yield k,project(p,k)


if __name__=='__main__':
    os.umask(0o077)
    if sys.argv[1:] in (['control'],['agent']):
        stage(sys.argv[1]);sys.exit()
    parser=argparse.ArgumentParser()
    parser.add_argument('--root',required=True,type=Path)
    parser.add_argument('--out',required=True,type=Path)
    args=parser.parse_args()
    files=dict(contexts(args.root))
    args.out.mkdir(mode=0o700,parents=False,exist_ok=False)
    for k,rows in files.items():
        for name,b in rows.items():
            f=args.out/k/name
            f.parent.mkdir(parents=True,exist_ok=True)
            with f.open('xb') as out:out.write(b)
        print(k,sha(sums(rows)))

