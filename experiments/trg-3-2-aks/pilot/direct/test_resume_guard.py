"""AKS selector order and exact recognition, without cluster access."""
from pathlib import Path
import copy
import json
import re
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0,str(Path(__file__).parent.resolve()))
import resume_guard as g
import test_render


class Guard(unittest.TestCase):
    def test_comparator(self):
        src=g.script(g.r.start())
        expr,=[x for x in re.findall("'([^']*)'",src,re.S) if 'as $aks' in x]
        c,i,d=test_render.sample(placement='intra')
        cfg=d['30-guard']
        with tempfile.NamedTemporaryFile() as f:
            f.write(json.dumps(cfg).encode())
            f.flush()
            obj=copy.deepcopy(cfg['items'][0])
            obj['metadata'].update(uid=i['namespace_uid'],resourceVersion='21')
            w=obj['webhooks'][0]
            w['objectSelector']={}
            w['namespaceSelector']['matchExpressions']=[
                dict(key='control-plane',operator='NotIn',values=['true']),
                dict(key='kubernetes.azure.com/managedby',operator='NotIn',values=['aks'])]
            def check(doc,ok):
                cp=subprocess.run(['jq','-ce','--arg','uid',i['namespace_uid'],'--arg','rv','21','--arg','r',
                    c['run'],'--slurpfile','plan',f.name,expr],input=json.dumps(doc).encode(),capture_output=True)
                self.assertEqual(cp.returncode,0 if ok else 4)
                if ok:
                    self.assertEqual(json.loads(cp.stdout)['selector'],doc['webhooks'][0]['namespaceSelector'])
            check(obj,True)
            w['namespaceSelector']['matchExpressions'].reverse()
            check(obj,True)
            for change in (
                lambda o:o['metadata'].update(uid=i['system_uid']),
                lambda o:o['metadata'].update(resourceVersion='22'),
                lambda o:o['webhooks'][0].update(failurePolicy='Ignore'),
                lambda o:o['webhooks'][0]['namespaceSelector']['matchExpressions'].append({}),
                lambda o:o['webhooks'][0]['namespaceSelector']['matchExpressions'].pop(),
                lambda o:o['webhooks'][0]['namespaceSelector']['matchExpressions'][0].update(operator='In'),
                lambda o:o['webhooks'][0]['namespaceSelector']['matchLabels'].update(other='x'),
                lambda o:o['webhooks'][0]['clientConfig'].update(caBundle='foreign'),
                lambda o:o['webhooks'][0]['objectSelector'].update(matchLabels={'test':'x'}),
            ):
                variant=copy.deepcopy(obj)
                change(variant)
                check(variant,False)

    def test_no_recreate(self):
        src=g.script(g.r.start())
        for s in ('activate source','activate webhook','create -f 10-rights','create -f 30-guard',
                  'create -f 50-control','bash recovery-check.sh'):
            self.assertNotIn(s,src)
        self.assertLess(src.index('read_guard "'),src.index('activate controller'))
        self.assertLess(src.index('TRG31 owner'),src.index('activate controller'))
        for fn in ('drive.sh','capture.sh'):
            code=(Path(__file__).parent/fn).read_text()
            self.assertIn('.namespaceSelector==$g[0].selector',code)
            self.assertIn('.metadata.uid==$g[0].uid and .metadata.resourceVersion==$g[0].rv',code)


if __name__=='__main__':unittest.main()

