# SPDX-License-Identifier: Apache-2.0
"""Build-time Python and synthetic checks. This file never opens a network connection."""
from pathlib import Path
import hashlib
import json
import os
import re
import ssl
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
commit = os.environ.get("TRG_GIT_SHA", "")
if not (re.fullmatch("[a-f0-9]{40}", commit) and int(commit, 16)):
    sys.exit("missing_commit")
if sys.version_info[:3] != (3, 12, 16) or os.getuid() != 10001 or os.getgid() != 10001:
    sys.exit("unexpected_python_or_user")
ctx = ssl.create_default_context()
if not ctx.check_hostname or ctx.verify_mode != ssl.CERT_REQUIRED:
    sys.exit("missing_tls")
for filename in ("storage/test_storage.py", "storage/test_orchestrate.py", "storage/test_live.py",
                 "bufferimage/test_buffer.py"):
    subprocess.run([sys.executable, "-I", "-B", "-S", str(ROOT / filename)],
                   check=True, timeout=70)
files = sorted(p for sub in ("storage", "bufferimage") for p in (ROOT / sub).iterdir() if p.is_file())
checks = {str(f.relative_to(ROOT)): hashlib.sha256(f.read_bytes()).hexdigest() for f in files}
print(json.dumps({"scope": "synthetic_build_only", "files": checks, "revision": commit}, sort_keys=True))
