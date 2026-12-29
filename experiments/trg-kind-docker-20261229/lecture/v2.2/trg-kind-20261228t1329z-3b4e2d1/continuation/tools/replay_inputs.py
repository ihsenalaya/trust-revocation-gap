"""Offline publication. Check source files directly and binary pins via the build manifest."""
from src.lab import ROOT,ok
import hashlib,json
def verify():
    protocol=ROOT/'protocol.yaml'
    ok(hashlib.sha256(protocol.read_bytes()).hexdigest()==(ROOT/'inventory/protocol.sha256').read_text().strip(),'protocol')
    pins={path:digest for digest,path in (line.split() for line in (ROOT/'inventory/executables').read_text().splitlines())}
    ok(set(pins)=={'tools/trg','tools/p14-agent'},'binary manifest')
    for path,sha in json.loads(protocol.read_bytes())['inputs'].items():
        f=ROOT/path
        ok(f.resolve()==f and f.is_relative_to(ROOT),'path')
        if not f.exists() and path in pins:
            ok(sha==pins[path],'binary pin')
        else:
            ok(sha==hashlib.sha256(f.read_bytes()).hexdigest(),path)
