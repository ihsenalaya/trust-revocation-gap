"""Software checks. No measurement output."""
import operations as o

def run():
    k=bytes.fromhex('e36e0a299f3992a8155ef22831bd3e06cfd607493e7a9c3f5a21db8afc366898')
    s=bytes.fromhex('ef9e0d56b5824d03b03c69bce4eecd44443eb30b0a81156e5860507fb4ee47327912f902d5482c99c84bc4d907deb79654cce3e79b6bdd40b884fb976f7b5508')
    assert o.check(k,b'fresh16-local-test',s)
    assert not o.check(k,b'fresh16-local-Test',s)
    assert not o.check(k,b'fresh16-local-test',s[:-1])
    m=dict(g=7,t=1000,r='test_grant',s=9,v=True)
    guard=lambda **kw:o.adjudicate(dict(m,**kw),2000,True,7,'test_grant',False)
    assert guard()=='accepted'
    assert guard(g=6)=='stale_generation'
    assert guard(r='other')=='stale_generation'
    assert guard(v=False)=='not_authorized_at_issue'
    assert guard(t=2001)=='expired'
    assert o.adjudicate(m,1000+o.TIMEOUT,True,7,m['r'],False)=='expired'
    assert o.adjudicate(m,2000,False,7,m['r'],False)=='no_current_grant'
    assert o.adjudicate(m,2000,True,7,m['r'],True)=='duplicate'
    print('fresh16 signed verification and boundaries OK')
