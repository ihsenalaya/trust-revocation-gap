"""Exercise scope guards using an isolated bash function. No external kubectl in PATH."""
import os
from pathlib import Path
import shutil
import subprocess as sp
import sys
import tempfile
import unittest
BASE=Path(__file__).resolve().parent
SCRATCH=BASE/'.scratch'
sys.path.insert(0,str(BASE))
from render import chart,net,limit,preseed
from scope_list import inventory
import json

STUB=r"""
set -eu
export PATH="$PWD/tools"
export TRG_KUBE_SYSTEM_UID=11111111-2222-4333-a444-555555555555
kubectl() {
    if [[ $1 == get && $2 == ns ]]; then printf '%s' "$TRG_KUBE_SYSTEM_UID"; return; fi
    if [[ $1 == get && $2 == crd ]]; then
        if [[ $TEST != vacant && ! -e gone.imagevalidatingpolicies.policies.kyverno.io ]]; then echo crd; fi
        return
    fi
    if [[ $1 == -n ]]; then shift 2; fi
    if [[ $1 == wait ]]; then return; fi
    if [[ $1 == delete ]]; then
      if [[ $TEST != clean ]]; then echo unsafe >&2; return 73; fi
      local obj="${2##*/}"
      jq -e --arg uid "$TRG_KUBE_SYSTEM_UID" '.preconditions.uid==$uid and .preconditions.resourceVersion=="opaque.1"' >/dev/null
      : >"gone.$obj"
      return
    fi
    if [[ $2 == pods ]]; then return; fi
    if [[ $2 == pods,* || $3 == -A ]]; then
        if [[ $TEST == foreign ]]; then echo '{"items":[{"metadata":{"uid":"other"}}]}'
        else echo '{"items":[]}'; fi
        return
    fi
    [[ $1 == get ]]
    if [[ $TEST == outage ]]; then return 42; fi
    if [[ $TEST == vacant || -e gone.$3 ]]; then return; fi
    local id=$TRG_KUBE_SYSTEM_UID
    if [[ $TEST == replaced ]]; then id=99999999-2222-4333-a444-555555555555; fi
    printf '{"metadata":{"uid":"%s","resourceVersion":"opaque.1","labels":{"trg31.io/trg-policy":"temporary"}}}\n' "$id"
}
source "$HELPER" "$1"
"""


class Guards(unittest.TestCase):
    def test_receipts(self):
        SCRATCH.mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(dir=SCRATCH) as folder:
            tmp=Path(folder)
            parts=limit(chart('1.35.10'),net(['10.0.0.1'],['10.1.1.2'],['10.2.2.3']))
            preseed(parts)
            for name,items in parts.items():
                (tmp/(name+'.json')).write_text(json.dumps({'items':items}))
            # Scope directory names are restricted. Regenerate under an isolated simple alias.
            alias=SCRATCH/('fixture-'+str(os.getpid()))
            tmp.rename(alias)
            try:
                payload=inventory(alias.name).encode()
            finally:
                alias.rename(tmp)
            (tmp/'scope.txt').write_bytes(payload)
            bash=shutil.which('bash')
            binaries=tmp/'tools'
            binaries.mkdir()
            for tool in ('jq','awk','openssl'):
                (binaries/tool).symlink_to(shutil.which(tool))
            import hashlib
            def command(mode,scenario):
                env=dict(HELPER=str(BASE/'retire.sh'),TEST=scenario,TRG_RETIRE_CONFIRMED='trg31-kyverno-only')
                if (tmp/'snapshot.txt').exists():env['TRG_SNAPSHOT_SHA256']=hashlib.sha256((tmp/'snapshot.txt').read_bytes()).hexdigest()
                return sp.run([bash,'-c',STUB,'fixture',mode],cwd=tmp,env=env,stdout=sp.PIPE,stderr=sp.PIPE)
            v=command('vacant','vacant')
            self.assertEqual(v.returncode,0,v.stderr)
            s=command('snapshot','full')
            self.assertEqual(s.returncode,0,s.stderr)
            (tmp/'snapshot.txt').write_bytes(s.stdout)
            self.assertEqual(len(s.stdout.split()),50)
            for scenario in ('foreign','replaced','outage'):
                x=command('retire',scenario)
                self.assertNotEqual(x.returncode,0)
                self.assertNotIn(b'unsafe',x.stderr)
            ok=command('retire','clean')
            self.assertEqual(ok.returncode,0,ok.stderr)
            self.assertIn(b'verified absent 47',ok.stdout)


if __name__=='__main__':unittest.main()
