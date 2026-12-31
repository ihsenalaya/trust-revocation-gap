"""Use the preceding offline builder unmodified except for the new context."""
from pathlib import Path
import sys
from hashlib import sha256
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
body=(HERE.parent/"fast/test_build.py").read_bytes()
if sha256(body).hexdigest()!="43e317c20a1e5502d143f3b1601213f9049534073700368a9bb4049837930a39":
    raise ValueError("builder drift")
src=body.decode().replace("import context_fast as fast","import context_fast4 as fast")
exec(compile(src,"offline-fast4","exec"))
