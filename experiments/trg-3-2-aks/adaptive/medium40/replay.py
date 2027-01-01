"""Reconcile the two H and I arms with the pinned public controls and GET schedules."""
import argparse
import csv
import hashlib
import io
import json
from pathlib import Path
import re
import sys
import types
from statistics import mean

HERE=Path(__file__).resolve().parent
H=HERE.parent/'medium39'
def load(path,checksum):
    data=path.read_bytes().replace(b'\r\n',b'\n')
    if hashlib.sha256(data).hexdigest()!=checksum or path.is_symlink():
        raise ValueError('invalid parent '+path.name)
    return data

SOURCE=load(H/'compare.py','8f9863ba5feb21e78d8cc508ae74be2df741af08abc72e5adb218c078a4f0ba1')
load(H/'windows.py','b31100236d089784bf42b49d849512eb8fe5d9d5b9537ffd2c6b5534199c2678')
sys.path.insert(0,str(H))
import compare as previous
import windows
from compare import need,unique

IMAGE='sha256:352dd1b885ab0399e146a8a6e134280f5a923a594d7b226c9b8ba8754df61fe9'
BINARY='f0445ded7ca05e7c30342b6ad9a67a78cfcb048cbb9a153cee1e6df0c3f98d5c'
HEAD='4e9d5deef6552dd8eaf096d7f9a2360b583be141'
REF={'h07':'aeeb1d548caaacdd81743d5a3a9e7c872720329f69480a8f65fec806eafc5dfc',
     'h09':'6fb0da9ed0062764a470f57d4637234126b149c8d1f2630ed94f011bcc6c83f7'}
windows.REVIEW='302e22309b4a056694212733c252b8981bdbeec0b17af3895d36dbdb7531db3f'
windows.LAYOUT={'h07':'470a26556be03c3631f3d29c968423bcddd49156bcb6d8a631d0a5d76b6392e0',
                'h09':'c52815ef818650f53048cc9fd12c4fed3596b19e09f5c707acedee816b4e98fc'}

def candidate():
    # Keep every data and timing check in H. Only the identity and output
    # column names differ. Never rewrite a value in the input evidence.
    text=SOURCE.decode()
    for old,new in ((previous.IMAGE,IMAGE),(previous.BINARY,BINARY),(previous.REVISION,HEAD),
                    ('adaptive32h-hg-v1','adaptive32i-hg-v1'),('a32h-','a32i-'),
                    ('a88h','a88i'),('A88H','A88I'),("'H'","'I'"),('h_minus_arm_','i_minus_arm_')):
        need(old in text, 'parent identity')
        text=text.replace(old,new)
    m=types.ModuleType('candidate_i')
    m.__file__=previous.__file__
    exec(compile(text,'I verification','exec'),m.__dict__)
    return m

def deliver(dst,data,generate):
    if generate and not dst.exists():
        with dst.open('xb') as f:f.write(data)
    need(not dst.is_symlink() and data==dst.read_bytes(),'mismatch '+dst.name)

def table(records):
    out=io.StringIO()
    w=csv.DictWriter(out,fieldnames=records[0],lineterminator='\n')
    w.writeheader()
    w.writerows(records)
    return out.getvalue().encode()

def intervals(arm,level):
    t=arm['multi']['timing']
    c=t['classes'][level]
    need(t['anchor']=='start' and c['matched']==c['n']==c['expected_anchor']==c['one_read']==c['due_reused'],
         'periodicity')
    return c

def check(block,work,generate,seen):
    ref=json.loads(load(H/'proof'/(block+'.json'),REF[block]),object_pairs_hook=unique)
    doc=json.loads((HERE/'proof'/(block+'.json')).read_bytes(),object_pairs_hook=unique)
    origin=list(previous.compare(block,ref,seen))
    h,=ref['arms']
    baseline=list(candidate().compare(block,doc,seen))
    i,=doc['arms']
    need(h['multi']['timing']['periods_ns']==i['multi']['timing']['periods_ns'],'period drift')
    dest=HERE/('gets-'+block+'.csv')
    if work:
        root=work.resolve()
        r=windows.reader(root/('a32i'+block[-1]),block,root.parent/'git/experiments/trg-3-1-aks')
        rows=windows.project(root,doc,r)
        windows.check(rows,i)
        deliver(dest,windows.encoded(rows),generate)
    with dest.open(encoding='ascii') as f:
        reader=csv.reader(f)
        need(tuple(next(reader))==windows.HEADER,'columns')
        rows=[(k,int(s),int(e),int(v)) for k,s,e,v in reader]
    deliver(dest,windows.encoded(rows),False)
    print(block,'trace, nominal, peaks',windows.check(rows,i))
    report=[]
    for level in previous.report.LEVELS:
        refrow,=[r for r in origin if r['priority']==level and r['version']=='H']
        group=[r for r in baseline if r['priority']==level]
        now=group[-1]
        for row in group[:-1]+[refrow,now]:
            v=row['version']
            low=float(now['rmst30_lo_ns'])-float(row['rmst30_hi_ns'])
            high=float(now['rmst30_hi_ns'])-float(row['rmst30_lo_ns'])
            for k in ('h_minus_arm_lo_ns','h_minus_arm_hi_ns'):
                row.pop(k,None)
            row.update(i_minus_arm_lo_ns=low if v!='I' else None,i_minus_arm_hi_ns=high if v!='I' else None,
                       direction=('faster' if high<0 else 'slower' if low>0 else 'uncertain') if v!='I' else '')
            row.update(wait_sum_ms=None,wait_max_ms=None,processing_sum_ms=None,put_lo_ms=None,put_hi_ms=None)
            if v in ('I','H'):
                a=i if v=='I' else h
                c=intervals(a,level)
                row.update(wait_sum_ms=c['wait_ns']['sum']/1e6,wait_max_ms=c['wait_ns']['max']/1e6,
                           processing_sum_ms=c['processing_ns']['sum']/1e6)
                events=[a['events'][f'{level.lower()}-{j}'] for j in range(1,5)]
                if all(e['get_v2'] and e['rv_equal'] and e['put_ns'] and e['api_ns'] for e in events):
                    row.update(put_lo_ms=mean(e['put_ns'][0] for e in events)/1e6,
                               put_hi_ms=mean(e['put_ns'][1] for e in events)/1e6)
            report.append(row)
    need(len(report)==18 and len({(r['version'],r['priority']) for r in report})==18,'population')
    deliver(HERE/(block+'.csv'),table(report),generate)
    print(block,'18 rows checked')

if __name__=='__main__':
    cli=argparse.ArgumentParser()
    cli.add_argument('--work',type=Path)
    cli.add_argument('--block',choices=REF)
    cli.add_argument('--generate',action='store_true')
    a=cli.parse_args()
    if a.work and not a.block:cli.error('private reader requires one block')
    seen=set()
    for b in ([a.block] if a.block else REF):
        check(b,a.work,a.generate,seen)
