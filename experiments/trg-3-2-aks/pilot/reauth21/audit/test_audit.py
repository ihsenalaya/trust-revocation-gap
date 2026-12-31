"""Reuse the frozen C16 scope, mounts, chain, vacant peers and closure tests."""
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import basis21 as b

s=b.adapted('test_audit.py').replace('in (16,17):','in (21,22):')
s=b.edit(s,'14,15,18,"16"','14,15,16,17,18,19,20,"21"')
s=b.edit(s,'run=b.tag(16)','run=b.tag(21)')
s=b.edit(s,'r.runtime(16,','r.runtime(21,')
# The tenth peer must still have a 36-character UID.
s=s.replace('str(k+1)*36','format(k+1,"036x")')
b.invoke('test_audit.py',s,globals())
