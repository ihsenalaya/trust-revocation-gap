"""Offline participant identity checks imported by the private PowerShell reader."""
import hashlib,types
from pathlib import Path
def parts(n):
    if n not in (11,12):raise ValueError('trial')
    path=Path(__file__).resolve().parent.parent/'direct/parts.py'
    raw=path.read_bytes().replace(b'\r\n',b'\n')
    if hashlib.sha256(raw).hexdigest()!='adad86e98075acbd03922908d22cee8eaaebca647c5c84a2441298152ebf6d7a':raise ValueError('parts identity')
    s=raw.decode().replace("r['name']==RUN+'-archive-'",f"r['name']=='trg32-pilot-c-{n}-archive-'")
    if n==12:s=s.replace('trg32-pilot-c-02','trg32-pilot-c-09')
    m=types.ModuleType('live_transport')
    exec(compile(s,'live_parts','exec'),m.__dict__)
    return m
