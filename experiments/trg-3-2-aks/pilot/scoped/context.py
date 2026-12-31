"""Assemble the isolated AKS leaf test from verified sources into a fresh private directory."""
from pathlib import Path
import hashlib
import sys

here=Path(__file__).resolve().parent
root=here.parents[1]
src31=root.parent/"trg-3-1-ebpf-enforcement/lecture/agent"
def get(path,expected):
    raw=path.read_bytes().replace(b'\r\n',b'\n')
    if hashlib.sha256(raw).hexdigest()!=expected:
        raise ValueError(f"{path.name} changed")
    return raw

def assemble(dst):
    dst.mkdir(mode=0o700,parents=False,exist_ok=False)
    (dst/"fence32").mkdir()
    src=get(root/"traffic/generation/main.go","6ac76f242a78c4bfab0b75276d63af0a73833e468015d44115d7aea227f3534d").decode()
    def between(a,b):
        return src[src.index(a):src.index(b)]
    main=between("// SPDX","// Signed lab actions")
    main=main.replace("trg32-gen-[au]","trg32-link-[au]").replace("count    = 40","count    = 80")
    for imp in ("crypto/ed25519","crypto/rand","encoding/hex","encoding/base64","strconv","sync/atomic"):
        main=main.replace('\t"'+imp+'"\n','')
    main+=between("type lease struct","func (g *guard) apply(")
    main+=between("func dial(","func attempt(")
    main+=src[src.index("// RawLink.Info"):]
    (dst/"leaf.go").write_bytes(main.encode())
    for name,pin in [("go.mod","5718679a9275c362a2b2cf104c733fa8291ee726826ac6bad15ced6eee384c8c"),
                     ("go.sum","0d0241e1d19a3109336423a29a623e9ae2ae3a41d555b35cff61445237786c21")]:
        (dst/name).write_bytes(get(src31/name,pin))
    (dst/"fence32/fence.go").write_bytes(get(root/"controller/fence32/fence.go",
        "d566efa189eb866206d0148f6887dde636ae67c44009ef6b0464c52721b7f3b6"))
    for name in ("Dockerfile","scoped.go","scoped_test.go"):
        (dst/name).write_bytes((here/name).read_bytes().replace(b'\r\n',b'\n'))
    for p in sorted(dst.rglob("*")):
        if p.is_file(): print(hashlib.sha256(p.read_bytes()).hexdigest(),p.relative_to(dst).as_posix())

if __name__=="__main__":
    assemble(Path(sys.argv[1]))
