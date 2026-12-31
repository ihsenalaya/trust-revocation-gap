"""C14/C15 only. Stdlib transport uses the signed scope for every stage."""
from pathlib import Path
import hashlib, types


def parts(n):
    if n not in (14, 15):
        raise ValueError('Idle campaign only')
    path = Path(__file__).resolve().parents[2] / 'direct/parts.py'
    body = path.read_bytes().replace(b'\r\n', b'\n')
    if hashlib.sha256(body).hexdigest() != 'adad86e98075acbd03922908d22cee8eaaebca647c5c84a2441298152ebf6d7a':
        raise ValueError('Transport code pin')
    source = body.decode('utf-8').replace('trg32-pilot-c-02', f'trg32-pilot-c-{n}')
    module = types.ModuleType(f'idle_parts_{n}')
    exec(compile(source, 'pinned parts', 'exec'), module.__dict__)
    return module
