"""Reuse the frozen C17 scope, mounts, chain, vacant peers and closure tests."""
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import basis18 as b

s=b.adapted('test_audit.py').replace('in (16,17):','in (18,):')
s=b.edit(s,'14,15,18,"16"','14,15,16,17,19,"18"')
s=b.edit(s,'run=b.tag(16)','run=b.tag(18)')
s=b.edit(s,'r.runtime(16,','r.runtime(18,')
b.invoke('test_audit.py',s,globals())