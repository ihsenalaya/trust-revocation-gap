"""C19/C20 specialize only the socket binding checks in the frozen 3.1 reader."""
import hashlib
from pathlib import Path
import types

SOURCE = Path(__file__).resolve().parents[4]/'trg-3-1-ebpf-enforcement/lecture/verifier/verify.py'
PIN = 'c6c8f73715eabd517530869a1aa0e61d4ccec7df55535c42da504849ae1871b2'


def install(x):
    """Call on an attempt-local reader before wrapping its application events."""
    raw=SOURCE.read_bytes().replace(b'\r\n',b'\n')
    if (SOURCE.is_symlink() or hashlib.sha256(raw).hexdigest()!=PIN or
            Path(x.v.probe_trace.__code__.co_filename).resolve()!=SOURCE.resolve()):
        raise ValueError('native transport source')
    src=raw.decode()
    src=src[src.index('def probe_trace('):src.index('def decision(')]

    def change(a,b):
        nonlocal src
        if src.count(a)!=1:
            raise ValueError('probe trace anchor')
        src=src.replace(a,b)

    change("            previous=0", """            dual=m=='persistent' and 'target' in (a,b)
            bindings={}
            servers={}
            previous=0""")
    change("                if m=='new'or i==0:", """                if dual:
                    meta=w['attempt'].get('recovery')
                    need(type(meta) is dict and type(meta.get('lane')) is int
                         and meta['lane'] in (0,1),'socket_lane')
                    lane=meta['lane']
                    if i<2:
                        need(i==lane and 'connected' in w and uint(port) and 0<port<=65535
                             and all(port!=v[1] for v in bindings.values()),'lane_establishment')
                        bindings[lane]=(conn,port)
                    bind=bindings[lane]
                    server=servers.get(lane)
                else:
                    need('recovery' not in w['attempt'],'unexpected_lane')
                if m=='new'or i==0 or (dual and i==1):""")
    change("                        tokens.add(server)", """                        tokens.add(server)
                        if dual:
                            servers[lane]=server""")
    change("    return records", """            if dual:
                need(set(bindings)==set(servers)=={0,1},'unobserved_lane')
    return records""")
    # Keep the attempt's scoped resource reader and all native timing checks.
    # A previous or later C16/C17/C18 reader must never see this specialization.
    v=types.ModuleType('recover19_verifier')
    vars(v).update(vars(x.v))
    exec(compile(src,'recover19/dual_tcp','exec'),vars(v))
    x.v=v
