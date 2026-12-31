"""Build the separate comparison binary in a disposable private staging tree."""
import argparse
import os
from pathlib import Path
import subprocess
import sys
import tempfile

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import overlay


def main():
    parser=argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("operator",type=Path)
    parser.add_argument("--output",type=Path,help="new private directory for the comparison operator")
    args=parser.parse_args()
    base=HERE.parents[1]/"controller"
    for filename,pin in overlay.BASE.items():
        overlay.pinned(base/filename,pin)
    script=(base/"build.sh").read_text()
    # Bash $0 points at the verified parent so that the original file and module
    # pins and all original tests run unmodified before this variant is staged.
    script=script[:script.index("go build -trimpath")]
    script+="""
python3 -I -B "$NV32_STAGE" stage
gofmt -w internal/controller/{trg31,trg31_effects,nv32_*}.go
go test -buildvcs=false -mod=readonly -count=1 -run '^TestNV32' ./internal/controller
go build -trimpath -buildvcs=false -mod=readonly -ldflags '-s -w' -o operator32-nv ./cmd
sha256sum operator32-nv
if [[ $# == 2 ]]; then
  mkdir "$out"
  install -m 700 operator32-nv "$out/"
fi
"""
    cmd=["bash","-c",script,str(base/"build.sh"),str(args.operator.resolve(strict=True))]
    if args.output:
        cmd.append(str(args.output.resolve()))
    # Use Linux tempfile semantics for the unchanged gate test (chmod 0444).
    with tempfile.TemporaryDirectory(prefix="nv32-") as tmp:
        env=dict(os.environ,TMPDIR=tmp,NV32_STAGE=str(HERE/"overlay.py"))
        return subprocess.run(cmd,env=env).returncode


if __name__=="__main__":
    raise SystemExit(main())
