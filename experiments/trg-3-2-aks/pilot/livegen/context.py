"""Only the four small sources, go.mod, Dockerfile and checksums reach the builder."""
import sys
import hashlib
from pathlib import Path
HERE=Path(__file__).resolve().parent
FENCE="d566efa189eb866206d0148f6887dde636ae67c44009ef6b0464c52721b7f3b6"
def sha(b):return hashlib.sha256(b).hexdigest()
def assemble(root):
    root.mkdir(exist_ok=False)
    (root/"fence32").mkdir()
    files={f:(HERE/f).read_bytes() for f in ("Dockerfile","livegen.go","process.go","livegen_test.go")}
    files["fence32/fence.go"]=(HERE.parents[1]/"controller/fence32/fence.go").read_bytes()
    if sha(files["fence32/fence.go"])!=FENCE: raise ValueError("fence32")
    files["go.mod"]=b"module trg32/livegen\n\ngo 1.27.5\n"
    manifest=""
    for name in sorted(files):
        b=files[name]
        (root/name).write_bytes(b)
        if name!="Dockerfile":manifest+=sha(b)+"  "+name+"\n"
    (root/"SHA256SUMS").write_bytes(manifest.encode())
    print(sha(files["Dockerfile"]+manifest.encode()))
if __name__=="__main__":assemble(Path(sys.argv[1]))
