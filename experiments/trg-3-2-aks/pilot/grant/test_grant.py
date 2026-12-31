"""Offline regression only. Never access a cluster or run a network server."""
import argparse,contextlib,hashlib,io,json,os,shutil,subprocess,sys,tempfile,unittest
from pathlib import Path
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import pinned as p
import context,probe,render,replay
LEAF='sha256:'+'5'*64
SIGNER='sha256:'+'6'*64
def emit(run='trg32-fresh-u-04',digest=LEAF,signer=SIGNER):
    return render.emit(run,'aks-fixture','lab.azurecr.io',digest,signer)

class ReceiptTests(unittest.TestCase):
    def test_run(self):
        for lane in 'ua':
            run=f'trg32-fresh-{lane}-04'
            fresh=emit(run)
            old=p.parent('render.py').emit(run[:-1]+'3','aks-fixture','lab.azurecr.io',LEAF)
            before=json.loads(old['pilot.json'].replace(run[:-1]+'3',run))
            after=json.loads(fresh['pilot.json'])
            source=after['source']['spec']
            self.assertFalse(source['automountServiceAccountToken'])
            self.assertEqual(source['containers'][0]['image'],'lab.azurecr.io/trg/d32-grant@'+SIGNER)
            source['containers'][0]['image']=before['controlImage']
            self.assertEqual(after,before)
            self.assertEqual(fresh['cleanup.sh'],old['cleanup.sh'].replace('trg32-fresh-[au]-03','trg32-fresh-[au]-04'))
            sh=fresh['run.sh']
            self.assertIn('await_state TRUSTED 20 > "$run/open.json"\nack_grant open',sh)
            self.assertIn('issue trusted\ndeliver 2 TRUSTED\nack_grant step2',sh)
            self.assertEqual(sh.count('issue trusted\n'),2)
            self.assertIn('sleep 4\nstage=restoration',sh)
            if shutil.which('bash') and os.name=='posix':
                for name in ('run.sh','cleanup.sh'):
                    subprocess.run(['bash','-n'],input=fresh[name],text=True,check=True)
    def test_refusals(self):
        for args in ({'run':'trg32-fresh-u-03'},{'signer':LEAF},{'signer':'sha256:'+'0'*64},{'signer':'latest'}):
            with self.assertRaises(ValueError):emit(**args)
    def test_signed_inputs(self):
        m=replay.reader(SIGNER)
        self.assertIn(SIGNER,m.A.module(True).check.__code__.co_consts)
        files={'render.json':emit()['pilot.json'].encode()}
        h=hashlib.sha256(files['render.json']).hexdigest()
        files['SHA256SUMS']=(h+'  ./render.json\n').encode()
        trusted=hashlib.sha256(files['SHA256SUMS']).hexdigest()
        with self.assertRaisesRegex(ValueError,'render drift'):
            replay.check(files,trusted,LEAF,'sha256:'+'c'*64)
        with self.assertRaisesRegex(ValueError,'manifest pin'):
            replay.check(files,'0'*64,LEAF,SIGNER)
        with self.assertRaises(KeyError):
            replay.check(files,trusted,LEAF,SIGNER)
    def test_build(self):
        with tempfile.TemporaryDirectory(dir=HERE) as tmp,contextlib.redirect_stdout(io.StringIO()):
            root=Path(tmp);s=root/'grant';leaf=root/'probe'
            context.assemble(s)
            self.assertEqual(p.sha((s/'SHA256SUMS').read_bytes()),'79c8ed85fa8c271777e3cedfa335a34a35ea7e3182bdc61739044027334eb282')
            probe.assemble(leaf)
            self.assertEqual(p.C.module('context.py').seal(leaf),'1b05c34b43834741d3a4b94b388d808d5112e41b6bf768fbb7279bc228a0d396')
            self.assertIn('^trg32-fresh-[au]-04$',(leaf/'leaf.go').read_text())
            if '--go' in sys.argv:
                # Match Fresh-3 offline tests, no kernel call. ACR verifies the actual ELF.
                (leaf/'trg31.o').touch()
                for path in (s,leaf):
                    env=dict(os.environ,GOTELEMETRY='off',GOPROXY='off',CGO_ENABLED='0',GOWORK='off',GOTOOLCHAIN='local',GOFLAGS='-mod=readonly')
                    for args in (['go','vet','./...'],['go','test','-count=1','./...']):
                        subprocess.run(args,cwd=path,env=env,check=True)
                # Isolated fixture. Redirect only the storage paths, no service, key or network.
                for path in (s/'ack.go',s/'source.go'):
                    data=path.read_text().replace('const root = "/state"','const root = "./state"').replace('"/signer/seed"','"./state/seed"')
                    path.write_text(data)
                shutil.copyfile(HERE/'flow_test.go',s/'flow_test.go')
                subprocess.run(['go','test','-count=1','-run','^TestFullFlow$','-v','.'],cwd=s,env=env,check=True)

if __name__=='__main__':unittest.main(argv=[sys.argv[0]],verbosity=2)
