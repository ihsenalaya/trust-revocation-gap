"""Generate only the signed withdrawal receipt for safe template restoration."""
import sys,pathlib
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parent))
import build_live as l

def prepare(d):
    n=l.number(d)
    c,i,p,t=l.validate(d)
    ev=d/'reassembled'/('close-c'+str(n))
    l.need(any(f.name in ('access.txt','access-kept'+str(n)+'.txt') and f.read_bytes().strip().endswith(b'verified withdrawal of named permissions; no namespace, journal, state or Secret removed') for f in ev.iterdir()),'no access receipt')
    j=l.read(d/'reassembled/capture/journal.json')
    end=dict(uid=j['metadata']['uid'],rv=j['metadata']['resourceVersion'],data=j['data'])
    signed=l.m.q.r if n==11 else l.m.signed
    s=signed.verify(end,c,i)
    l.need(s['Generation']>t['prior_generation'] and s['State']=='REVOKED' and end['uid']==i['journal_uid'],'latest withdrawal')
    if not (d/'end.json').exists(): l.write(d,{'end.json':l.packed(end)})
    l.need(l.read(d/'end.json')==end,'receipt drift')
if __name__=='__main__':prepare(pathlib.Path(sys.argv[1]))
