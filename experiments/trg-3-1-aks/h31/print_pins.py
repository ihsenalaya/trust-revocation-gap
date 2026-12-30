# SPDX-License-Identifier: Apache-2.0
"""Azure build only. Emit sanitized pre-acquisition pins without starting a session."""
from pathlib import Path
import sys
sys.path.insert(0, "/p5")

import run
import plan


def main():
    pair = run.arm.main_pair()
    run.need(pair == plan.first_pair(), "build_first")
    lines = run.lineage_rows(pair, 1)
    modules = {k: run.file_sha(Path("/p5") / k) for k in run.MODULES}
    run.need(all(x["primary_sha256"] == modules["primary.jsonl"] for x in lines), "build_primary")
    binary = run.file_sha(run.BINARY)
    run.need(run.PIN_PATH.read_text("ascii") in (binary, binary+"\n"), "build_binary")
    pins = dict(operator_sha256=binary, runner_sha256=run.file_sha(Path(run.__file__)),
                dual_sha256=run.file_sha(Path(run.dual.__file__)), modules=modules,
                lineage_sha256={k:run.digest(run.pack(r)) for k,r in zip(
                    ("h31a01","h31u01"), lines, strict=True)})
    print("H31_PINS", run.pack(pins).decode("ascii"))


if __name__ == "__main__":
    main()
