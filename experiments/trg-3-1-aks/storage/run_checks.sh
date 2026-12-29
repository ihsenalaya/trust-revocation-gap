#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Run only in Azure Linux ACI with user-assigned managed identity.
set -eu
umask 077
cd /opt/trg/storage
export TRG_IDENTITY=aci
stage=runtime
trap 'rc=$?; if [ "$rc" -ne 0 ]; then printf "{\"stage\":\"%s\",\"passed\":false}\n" "$stage"; fi' EXIT
python3 -I -B -S - <<'PY'
import hashlib, json, pathlib, sys
if sys.platform != "linux" or sys.version_info[:2] != (3, 12):
    sys.exit(2)
names = ("blob.py", "collector.py", "azure_probe.py", "safety.py", "orchestrate.py",
         "test_storage.py", "test_orchestrate.py", "run_checks.sh")
digests = {name: hashlib.sha256(pathlib.Path(name).read_bytes()).hexdigest() for name in names}
print(json.dumps(dict(stage="runtime", python=sys.version.split()[0], sha256=digests), separators=(",", ":")))
PY
for stage in storage orchestrate; do
    python3 -I -B -S - "$stage" <<'PY'
import importlib, io, json, sys, unittest
sys.path.insert(0, "/opt/trg/storage")
stage = sys.argv[1]
try:
    module = importlib.import_module("test_" + stage)
    suite = unittest.defaultTestLoader.loadTestsFromModule(module)
    result = unittest.TextTestRunner(stream=io.StringIO()).run(suite)
except Exception as exc:
    print(json.dumps(dict(stage=stage, error=type(exc).__name__)))
    sys.exit(2)
ok = result.wasSuccessful() and not result.skipped and result.testsRun == dict(storage=9, orchestrate=4)[stage]
failed = [case.id() for case, _ in result.errors + result.failures]
print(json.dumps(dict(stage=stage, tests=result.testsRun, passed=ok, failed=failed)))
sys.exit(0 if ok else 1)
PY
done
stage=azure
python3 -I -B -S azure_probe.py "${1:-/dev/shm/result.json}"
printf '%s\n' '{"stage":"all","passed":true}'
