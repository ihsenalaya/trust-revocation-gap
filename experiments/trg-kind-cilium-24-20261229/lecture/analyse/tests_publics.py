"""Replay the preserved tests plus the independent suites in separate Python processes."""
import ast,hashlib,subprocess,sys,tempfile,zipfile,shutil,re
from pathlib import Path
BASE=Path(__file__).resolve().parents[1]
C='trg-kind-20261228t1329z-3b4e2d1'
def reference(dest):
    file=BASE/'reference/controle-trg-kind-d6.zip'
    digest=hashlib.sha256(file.read_bytes()).hexdigest()
    if digest!='4845491561d89101dffca037b82b826409df11f69c93d8181581dfb0598d423a' or digest!=Path(str(file)+'.sha256').read_text().split()[0]:
        raise ValueError('archive D6')
    with zipfile.ZipFile(file)as z:z.extractall(dest)
    subprocess.run(['sha256sum','-c','--quiet','SHA256SUMS'],cwd=dest,check=True)
def run(root,script):
    p=subprocess.run([sys.executable,'-I','-B',script],cwd=root,text=True,stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
    if p.returncode:
        print(p.stdout[-1800:],file=sys.stderr)
        raise ValueError(script)
    n=sum(int(i) for i in re.findall(r'^Ran (\d+) tests?',p.stdout,re.MULTILINE))
    if n==0:raise ValueError('aucun test')
    print(script,n,flush=True)
    return n
def main():
    with tempfile.TemporaryDirectory()as tmp:
        ref=Path(tmp)/'reference'
        reference(ref)
        prior=run(ref,'analyse/tests_publics.py')
        if prior!=279:raise ValueError('suite de référence')
        subprocess.run(['sha256sum','-c','--quiet','SHA256SUMS'],cwd=ref,check=True)
        target=Path(tmp)/'native'
        shutil.copytree(BASE/'phase/acquisition/continuation',target)
        shutil.copyfile(ref/'v2.3'/C/'continuation/src/p2.py',target/'src/p2.py')
        # The only function imported by the clock unit test is clocks(). Load its
        # exact source in isolation. Private signature modules are not distributed.
        f=target/'src/p2_replay.py'
        body=f.read_text()
        [fn]=[n for n in ast.parse(body).body if isinstance(n,ast.FunctionDef) and n.name=='clocks']
        (target/'src/clock_unit.py').write_text('from .p2 import require\nCAMPAIGN = '+repr(C)+'\n'+ast.get_source_segment(body,fn)+'\n')
        check=target/'tests/test_binding24.py'
        check.write_text(check.read_text().replace('p2_evidence as ev,p2_replay','p2_evidence as ev,clock_unit as p2_replay'))
        extra="""    def test_exact_native_offset(self):
        meta=dict(attempt='a',clock_id='k',epoch=dict(utc_ns=1,mono_ns=1))
        row=dict(campaign=p2_replay.CAMPAIGN,attempt='a',status='TIMEOUT',clock_id='k',node='n',start_utc_ns=5000001,start_mono_ns=1)
        self.assertEqual(p2_replay.clocks([row],meta),{'n':[0,0]})
    def test_over_native_offset(self):
        row=dict(campaign=p2_replay.CAMPAIGN,attempt='a',status='TIMEOUT',clock_id='k',node='n',start_utc_ns=5000002,start_mono_ns=1)
        with self.assertRaisesRegex(ValueError,'unverified clock continuity'):
            p2_replay.clocks([row],dict(attempt='a',clock_id='k',epoch=dict(utc_ns=1,mono_ns=1)))
"""
        check.write_text(check.read_text().replace('    def test_bad_clock(self):',extra+'    def test_bad_clock(self):'))
        added=run(target,'tests/test_binding24.py')
        for s in ('analyse/test_gate24.py','analyse/test_mesures.py','correctif/test_watch.py','historique/test_schema23.py','analyse/liaison/test_liaison.py','analyse/flux/test_flux.py','analyse/test_gate.py'):
            added+=run(BASE,s)
        if added!=145:raise ValueError('nombre de contrôles complémentaires inattendu')
        print(f'{prior} tests historiques + {added} complémentaires = {prior+added}')
if __name__=='__main__':main()

