"""C09 → C12 (technical incident) → C13. Public mode: standard library only."""
import argparse,hashlib,sys,types
from pathlib import Path
HERE=Path(__file__).resolve().parent
BASE=HERE.parent/'renewal3/compare'
sys.path.insert(0,str(HERE))
SHA={
'project':'79516ec90150f2a1e90c2cb41c54f87571338d450ed1c0c6659e1f1a31290ea0',
'compare':'3afddbb70c628c4c10d7dd89fa6f7283518c9f3e128b9476d0c00801fbc5aef6',
'detail':'921ea00d2bf5a01fdd9c105bf16000c18f525ebcd84526897f61eed0ffb2f67f',
'report':'0841928d0918a71d9ca5b1b8fa90f53a78a1173809913295fec3f5f54dfee73d',
'latency':'4e4d349ef1b13d877f3d6eac64075f9e77de5cddcad2e008318c9aebe027450f'}
ABORT='2e6b0e03f6239be11826ee1125f96866ed22e3157e8676d497b9b7dd7d3a3e84'
PREFIX='8299b9031bc022b552fe49d46c7dd8681837ce8eb3a2e6f0936868a5cacb7236'
def branch(n):
    if n not in (9,10,11,13):raise ValueError('no C12 traffic')
    return HERE if n==13 else BASE

def load(kind,changes):
    path=BASE/(kind+'.py')
    src=path.read_bytes().replace(b'\r\n',b'\n')
    if hashlib.sha256(src).hexdigest()!=SHA[kind]:raise ValueError('parent mismatch '+kind)
    text=src.decode()
    for before,after,count in changes:
        if text.count(before)!=count:raise ValueError('review adapter '+before)
        text=text.replace(before,after)
    name=kind if kind!='project' else 'extract13'
    mod=types.ModuleType(name)
    mod.__file__=str(path)
    mod.branch=branch
    mod.link=link
    sys.modules[name]=mod
    exec(compile(text,str(path),'exec'),mod.__dict__)
    return mod

def incident():
    return dict(run='C12',node='B',status='INVALID_PRE_DISTRIBUTION',initial_generation=65,
                final_generation=192,source_sha256=ABORT,prefix_sha256=PREFIX,measurements=0,
                prepare_exit=1,recheck_exit=4,retry='C13')

def link(left,right):
    if left['node']=='A':
        return left['run']=='C10' and right['run']=='C11' and left['final_generation']==right['prior_generation']
    evidence=c.tab((HERE/'C13'/'interruption.csv').read_bytes())
    return evidence==[incident()] and left['run']=='C09' and right['run']=='C13' and (
        left['final_generation']==evidence[0]['initial_generation'] and
        evidence[0]['final_generation']==right['prior_generation'])

def modules():
    global c
    c=load('compare',[
        ("12:'B'", "13:'B'",1),
        ("root=HERE/f'C","root=branch(n)/f'C",1),
        ("a['final_generation']==b['prior_generation']","link(a,b)",1),
        ('studies[21-n]','studies[9 if n==13 else 10]',1),
        ("return validate(n,entries)",'''if n==13:
        need(tab(entries.pop("interruption.csv"))==[incident()],"incident lineage")
    return validate(n,entries)''',1)])
    c.incident=incident
    detail=load('detail',[("path=c.HERE/f'D","path=branch(n)/f'D",1)])
    report=load('report',[('range(9,stop+1)','(9,10,11,13)',2),('range(11,stop+1)','(11,13)',1),
                          ("d=c.HERE/run","d=branch(n)/run",1)])
    latency=load('latency',[('range(9,stop+1)','(9,10,11,13)',1),("c.HERE/f'D","branch(n)/f'D",2),
        ("c.HERE/f'T","branch(n)/f'T",2),
        ('''    import importlib.util
    spec=importlib.util.spec_from_file_location('extract32',c.HERE/'project.py')
    p=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(p)''',"    p=sys.modules['extract13']",1)])
    return detail,report,latency

def emit(d,copies,prefix,detail,latency):
    import replay13
    replay13.b.number(d)
    m=load('project',[("        import replay_live","        import replay13 as replay_live",1)])
    entries,supplement=m.project(d,13,copies,prefix,'replayed-live.json')
    proof=replay13.b.read(d/'retry.json')
    c.need(proof['prior_capture_sha256']==ABORT and proof['prior_generation']==192 and
           proof['incident12']['prefix.json']==PREFIX and proof['retry_of']==replay13.b.RETRY,'C12 predecessor')
    detail.validate(c.validate(13,entries),supplement)
    entries['interruption.csv']=c.encode([incident()])
    c.seal(HERE/'C13',entries)
    c.seal(HERE/'D13',supplement)
    latency.project(d,13)

def public(report,latency):
    files=report.generate(13)
    files['latency.csv']=latency.review(13)
    files['interruption.csv']=(HERE/'C13/interruption.csv').read_bytes()
    text=files['COMPARAISON.md'].decode()
    title,body=text.split('\n',1)
    note=('Sur B, la première tentative C12 a échoué avant distribution du plan. '
          'Elle a laissé 127 engagements signés entre les générations 65 et 192, dont le dernier retrait. '
          'Le contrôle C13 reprend avec un nouveau Pod et le même journal. '
          'C12 reste une interruption technique sans mesure réseau. Le bras B a donc connu une exposition supplémentaire du contrôleur avant C13.\n')
    files['COMPARAISON.md']=(title+'\n\n'+note+body).encode()
    c.seal(HERE/'paired',files)
    print(c.digest(c.manifest(files)))

if __name__=='__main__':
    a=argparse.ArgumentParser()
    a.add_argument('--private',type=Path)
    for k in ('copies','prefix'):a.add_argument('--'+k,nargs=2)
    args=a.parse_args()
    detail,report,latency=modules()
    if args.private:
        c.need(args.copies and args.prefix,'double receipts')
        emit(args.private,args.copies,args.prefix,detail,latency)
    else:c.need(not args.copies and not args.prefix,'private args')
    public(report,latency)
