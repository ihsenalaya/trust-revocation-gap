"""Preserve the complete sync21 Pod template; select only the trial arm."""
import json,subprocess,sys
from pathlib import Path
src=Path(__file__).resolve().parents[1]/'sync21/pod.py'
node,image,name,arm=sys.argv[1:]
if arm not in ('base','guard'):
    raise ValueError('arm')
obj=json.loads(subprocess.check_output([sys.executable,'-IB',str(src),node,image,name]))
for c in obj['spec']['containers']:
    c['env'].append(dict(name='MODE',value=arm))
print(json.dumps(obj))
