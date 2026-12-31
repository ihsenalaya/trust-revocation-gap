"""Apply a bounded change to a fresh copy of the exact revoke33 module."""
import hashlib
from pathlib import Path
import shutil
here = Path(__file__).resolve().parent

def base(name, digest):
    data = Path(name).read_bytes()
    if hashlib.sha256(data).hexdigest() != digest:
        raise ValueError('unexpected input '+name)
    return data.decode()

def once(s, old, new):
    if s.count(old)!=1:
        raise ValueError(old)
    return s.replace(old,new)

api=base('api.go','42b001e8c08a9e5af05c9de54d3d8d8ad5a328d6ebddf8b0cca5dcd20998abaf')
service=base('agent32.go','35e54a67d537754070e69646b654ee41d23ae8af5b8945142f9e9f1a50331013')
lo=api.index('w := ata.Spec.Workload')
hi=api.index('begin, end, e := a.read32',lo)
valid=once(api[lo:hi], 'return ata, response{}, reject','return false')
api=once(api,api[lo:hi],'if !validAssessment34(c,ata){return ata,response{},reject}\n')
api+='\nfunc validAssessment34(c config,ata assessment)bool{\n'+valid+'return true\n}\n'
api=once(api,'MaxIdleConnsPerHost: 2','MaxIdleConnsPerHost: 3, ForceAttemptHTTP2: true')
service=once(service,'ata, r, e := s.api.decision(ctx)','ata, r, e := s.api.afterNotice(ctx, first)')
Path('api.go').write_text(api)
Path('agent32.go').write_text(service)
for f in ['parallel.go','parallel_test.go']:
    shutil.copyfile(here/f,f)
