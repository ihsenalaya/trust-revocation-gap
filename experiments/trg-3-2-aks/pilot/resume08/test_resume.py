"""Static and optional private history checks. No transport, filesystem writes or network."""
import argparse
import copy
import importlib.util
import sys
import unittest
from pathlib import Path
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import run as u
import pins

spec=importlib.util.spec_from_file_location('withdraw08',HERE/'withdraw.py')
module=importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
w=module.helpers()
private=None
pairs=[(h,h)for h in u.C06_SHA+u.C07_SHA]

class ResumeTests(unittest.TestCase):
    def test_fragment_identity(self):
        capture,part,reader=u.make()
        self.assertIn('name='+u.C08+'-archive-',capture)
        self.assertIn('name='+u.C08+'-archive-',part)
        uid=str(__import__("uuid").UUID(int=42))
        row=dict(kind='trg32-private-tgz',name=u.C08+'-archive-0',namespace='trg31-system',
                 uid=uid,index=0,parts=1,sha256='f'*64)
        self.assertEqual(reader.records(u.encoded(row)),[row])
        for prior in (u.RUN,u.C06,u.C07):
            with self.assertRaises(ValueError):
                reader.records(u.encoded(dict(row,name=prior+'-archive-0')))
        with self.assertRaises(ValueError):u.make(7)

    def test_prior_pairs(self):
        for i in range(6):
            with self.subTest(index=i):
                bad=list(pairs)
                bad[i]=(bad[i][0],'0'*64)
                with self.assertRaisesRegex(ValueError,'wrong predecessors'):
                    u.history(Path(u.C06+'-run'),bad)

    def test_boundary(self):
        text=u.check_script().decode()
        for x in ('Generation==197','spec_sha256','template==$b[0].template','node==$i[0].nodes[0]',
                  '.plan=="{}"','(.items|length)==0','any($b[0].policies[]'):
            self.assertIn(x,text)
        for word in (' patch ',' exec ',' delete ',' create '):
            self.assertNotIn(word,text)

    def test_metadata_closure(self):
        files=w.retained(u.C08)
        probe=files['inspect_pins.py'].decode()
        compile(probe,'pins','exec')
        for x in ("folder.get('count')==4","gates['count']==3","len(history)!=3","prior.split(',')[1:]","local.get('count')==6"):
            self.assertIn(x,probe)
        for key in ('inspect.sh','access.sh'):
            src=files[key].decode()
            for word in (u.C08,u.AGENT,'inventory08','renewal2','(.prior_pods|length)==3',
                         'select(.replicas==1)','(.replicas==0','prior_generation==197',u.sha(files['inspect_pins.py'])):
                self.assertIn(word,src)
            self.assertNotIn('delete namespace',src)
            self.assertNotIn('bash retire.sh',src)
        with self.assertRaises(ValueError):w.retained(u.C06)

    def test_private_history_if_supplied(self):
        if private is None:self.skipTest('private --prior not supplied')
        image=u.render.read(private/'settings.json')['images']['agent'].split('/')[0]+u.AGENT
        values=u.documents(private,pairs,image)
        t=values['predecessor']
        self.assertEqual(t['attempt'],u.C08)
        self.assertIsNone(t['retry_of'])
        self.assertEqual(t['continuation_of'],u.C06)
        self.assertEqual(t['interrupted'],u.C07)
        self.assertEqual(t['prior_generation'],197)
        self.assertEqual(values['basis']['plan'],'{}')
        self.assertEqual(values['inventory'],u.render.read(private/'inventory.json'))
        for key in ['10-rights','30-guard','50-control','60-witness']:
            self.assertEqual(values[key],u.render.read(private/(key+'.json')))
        self.assertEqual(u.r.scope(values['settings'],values['inventory']),
                         u.r.scope(u.render.read(private/'settings.json'),values['inventory']))
        with self.assertRaisesRegex(ValueError,'expected published renewal agent'):
            u.documents(private,pairs,t['prior_agent'])
        files=u.scripts(private.parent/(u.C05+'-run'))
        self.assertIn(u.C08,files['drive.sh'].decode())
        self.assertIn(u.C08,files['attach.sh'].decode())
        self.assertIn('(.prior_pods|index($uid))==null',files['attach.sh'].decode())
        startup=files['start.sh'].decode()
        for word in ('patch cm','replace",path:"/spec/template','delete cm','stage=attach\nexit'):
            self.assertNotIn(word,startup)
        for word in ('sha256sum --quiet -c RETRY_SHA256SUMS','select($b[0].node==$node','PREFIX_B_SHA256',
                     'for typ in Role RoleBinding','check.sh','spec_sha256','generation=','stage=attach',
                     '.Version>($p[0].journal.data.record|fromjson|.Version)'):
            self.assertIn(word,startup)
        for key in ['close.sh','close-snapshot.sh']:
            src=w.native(private.parent/(u.C08+'-run'),key,u.C08).decode()
            self.assertIn('renewal2',src)
            self.assertIn(u.AGENT,src)
            self.assertIn('.prior_generation==197',src)

    def test_metadata_observer_scope(self):
        for n in (3,4):
            part=pins.observer(n)
            self.assertIn('if len(set(history))!=len(history)',part)
            self.assertIn('sorted(history[1:])',part)
            self.assertIn('for name in entries:',part)
            self.assertIn('os.stat(name,dir_fd=d,follow_symlinks=False)',part)
            for operation in ['os.open(name','bpf_obj_get',' import socket','os.unlink','O_RDWR','O_CREAT']:
                self.assertNotIn(operation,part)
        with self.assertRaises(ValueError):pins.observer(2)

    def test_metadata_refusals(self):
        if private is None:self.skipTest('private --prior not supplied')
        rows=pins.history(private)
        reports=[]
        for row in rows:
            metadata=copy.deepcopy(rows[-1]['probe']['first'])
            root=metadata['pins']['trg32']
            del root['prior_uid'],root['prior_unopened']
            root['pod_uid']=row['pod']
            root['pod']=copy.deepcopy(row['probe']['first']['pins']['trg32']['pod'])
            reports.append(metadata)
        good=dict(version='metadata-history-v1',boot=rows[0]['boot'],start=1,end=10**9+1,
                  first=reports,second=copy.deepcopy(reports))
        pins.match(rows,good)
        for key in ('boot','duration','count','unstable','previous','marker','extra'):
            r=copy.deepcopy(good)
            if key=='boot':r['boot']='test'
            if key=='duration':r['end']-=1
            if key=='count':r['first'].pop()
            if key=='unstable':r['second'][0]['pins']['trg32']['pod']['inode']+=1
            if key=='previous':
                for image in ('first','second'):
                    r[image][0]['pins']['trg32']['pod']['inventory_sha256']='0'*64
            if key=='marker':
                for image in ('first','second'):r[image][-1]['gates']['marker_verified']=False
            if key=='extra':
                for image in ('first','second'):r[image][-1]['pins']['trg32']['pod']['entries'].append("extra")
            with self.assertRaises(ValueError):pins.match(rows,r)

if __name__=='__main__':
    cli=argparse.ArgumentParser()
    cli.add_argument('--prior',type=Path)
    opt,other=cli.parse_known_args()
    private=opt.prior
    unittest.main(argv=[sys.argv[0],*other])
