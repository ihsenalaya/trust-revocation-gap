"""C16/C17 transport. No alternate run may be read."""
from pathlib import Path
import hashlib

body=(Path(__file__).resolve().parents[2]/'idle32/launch/transport_idle.py').read_bytes().replace(b'\r\n',b'\n')
if hashlib.sha256(body).hexdigest()!='22b376a20aba07f398e2c1cce5c2e5be260dbab6f0689a27b3ed72bef3215f2d':
    raise ValueError('idle32 transport drift')
exec(compile(body.replace(b'(14, 15)', b'(16, 17)'), 'transport-mixed16','exec'), globals())
