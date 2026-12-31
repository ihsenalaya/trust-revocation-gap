"""Read-only public checks, including independent app eligibility and the age cutoff."""
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import types
file=Path(__file__).with_name('latency.py').resolve()
x=types.ModuleType('mixed_latency')
x.__file__=str(file)
exec(compile(file.read_bytes(),str(file),'exec'),vars(x))
from common import need,tab,readset,HERE,sha,PAIRS


def published(node):
    before,after=PAIRS[node]
    files=readset(HERE/('latency-inputs-'+node))
    results=x.summarize(node,files)
    need(results==readset(HERE/('latency-'+node)),'contrast drift')
    # The app reader is independent of the transport reader. Check their intersection.
    app=HERE.parent/'app'/f'C{after}'
    raw=(app/'operations.csv').read_bytes()
    receipt=x.json.loads((app/'result.json').read_bytes())
    summary,=tab(readset(HERE/('inputs-'+node))['summary.csv'])
    need(sha(raw)==receipt['sha256'] and receipt['archive']==summary['source_sha256'],'application receipt')
    rows={('_'.join([r['src'],r['dst'],r['mode']]),r['seq']):r for r in tab(raw)}
    slots=[z for z in tab(files['slots.csv']) if z['run']==f'C{after}' and 'target' in z['flow']]
    need(len(slots)==1920 and {(z['flow'],z['slot']) for z in slots}==
         {k for k,r in rows.items() if r['in120']},'common phase')
    for s in slots:
        r=rows[s['flow'],s['slot']]
        need(s['eligible']==x.legitimate(r) and s['success']==int(r['outcome']=='ok'),'selection')
    late=tab(files['delayed.csv']) if files['delayed.csv'] else []
    recent=[s for s in late if s['run']==f'C{after}']
    need({(s['flow'],s['slot']) for s in recent}=={k for k,r in rows.items() if r['deferred']},
         'strict delivery window')
    for s in recent:
        r=rows[s['flow'],s['slot']]
        need((s['decision'],s['executed'],s['app_age_ns'])==(r['decision'],r['executed'],r['age_ns']),
             'different decision')
    for s in late:
        if s['run']==f'C{before}':
            need(s['executed'] is s['app_age_ns'] is s['decision'] is None,'prior execution unknown')
    print(node,'public transport and application projections agree')


def arithmetic():
    # Interval subtraction, nearest-rank p95, and complete denominators including losses.
    a,b={},{}
    for k in range(20):
        a[k]=dict(success=1,edge=0,lo_ns=20,hi_ns=22,eligible=None)
        b[k]=dict(success=1,edge=0,lo_ns=20+k,hi_ns=24+k,eligible=1)
    for k,row in [(20,dict(success=0)),(21,dict(eligible=0)),(22,dict(edge=1))]:
        a[k]=a[0]
        b[k]=dict(b[0],**row)
    result=x.distribution('arithmetic','slot',a,b)
    need([result[k] for k in ('planned_app','common','common_success','paired')]==[23,23,21,20],'sample')
    need(result['delta_median_lo_ns']==7.5 and result['delta_median_hi_ns']==13.5 and
         result['delta_p95_lo_ns']==16 and result['delta_p95_hi_ns']==22,'interval')
    need(x.distribution('arithmetic','slot',{},b)['delta_median_lo_ns'] is None,'empty')


if __name__=='__main__':
    arithmetic()
    for node in PAIRS:
        if (HERE/('latency-'+node)).exists():published(node)
