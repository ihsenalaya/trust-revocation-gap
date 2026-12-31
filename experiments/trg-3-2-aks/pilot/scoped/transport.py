"""Keep the original output descriptor even for errors inside a redirected command."""
import hashlib
from pathlib import Path
import sys
src=Path(__file__).with_name("run.sh").read_bytes()
if hashlib.sha256(src).hexdigest() != 'a6c3fcb8fbc4da1cff871fbd58c13fea71137f47e4271a419bf3f83fa9433aab':
    raise ValueError("unrecognized transfer script")
data=src.decode().replace("trap seal EXIT","exec 3>&1 4>&2\ntrap seal EXIT").replace("trap - EXIT","trap - EXIT\n exec 1>&3 2>&4")
with Path(sys.argv[1]).open('xb') as f:
    f.write(data.encode())
