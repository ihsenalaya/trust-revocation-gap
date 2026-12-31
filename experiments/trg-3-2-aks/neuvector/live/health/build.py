"""Assemble the HTTP05 single-process leaf and its matching qualification image."""
import argparse
from hashlib import sha256
import os
from pathlib import Path
import re
import subprocess
import sys

HERE = Path(__file__).resolve().parent
OLD_ELF = "e793455470ec6a8baab2a9a54322e0d431ffba1bd43eab77895c138e4596b2cd"
OLD_CHECK = "sha256:dd3445b6771a91e9d94cbce010d8f68917890f505aeb2f959934ee0f730a38dc"
OLD_HTTP = "sha256:6844d32719f91c0446ec83a896aaed86f06a3b8cd61b263103b61641261ac2b8"


def read(path, pin=None):
    raw = path.read_bytes().replace(b"\r\n", b"\n")
    if path.is_symlink() or pin and sha256(raw).hexdigest() != pin:
        raise ValueError(f"source mismatch {path.name}")
    return raw.decode()


def write(path, text):
    path.parent.mkdir(exist_ok=True, parents=True)
    path.write_bytes(text.encode())


def once(text, before, after):
    if text.count(before) != 1:
        raise ValueError("unexpected source " + before[:40])
    return text.replace(before, after)


def sources(root, dst):
    upstream = root.parent / "trg-3-1-ebpf-enforcement/lecture/agent"
    c = read(upstream / "guard.c", "f5ee65d048c7e43e596230d0ac281fe209293039e6a3225e2b72e647a324f990")
    c = once(c, "INLINE int guard(", read(HERE / "health.h") + "\nINLINE int guard(")
    c = once(c, "    INC(c->drops);",
             "    if (health(skb,d)) { INC(c->passes); return 1; }\n    INC(c->drops);")
    t = read(upstream / "guard_test.c", "37c359d888146969b3e46f1017791bd63f66011fa3f1f9bb1777f9ab2f68a15a")
    t = once(t, "static u64 ticks;", "static u64 ticks, limit;")
    t = once(t, "    assert(m==&trg31_lease", """    if (m==&trg32_health) return key==50000 && limit ? &limit : 0;
    assert(m==&trg31_lease""")
    t = once(t, "int main(void)", read(HERE / "health_test.h") + "\nint main(void)")
    marker = "    assert(stats[0].passes==2 && stats[1].passes==2);"
    t = once(t, marker, marker + "\n    health_checks();")
    dst.mkdir(mode=0o700, exist_ok=False)
    write(dst / "guard.c", c)
    write(dst / "guard_test.c", t)


def contexts(root, dst, acr=False):
    if not acr:
        binary = (dst / "trg31.o").read_bytes()
        if not binary.startswith(b"\x7fELF\x02\x01") or binary[18:20] != b"\xf7\x00":
            raise ValueError("expected bpfel object")
        pin = sha256(binary).hexdigest()
    else:
        pin = "$ELF"
    live = root / "neuvector/live"
    read(live / "http04.py", "547f45c82a9ab77ec5b3d7dac882224e4499f1ff242f4b794394e9e9c1e1ae9a")
    read(live / "web.go", "b5698ab6d2b15e16c8325d9734f3b5f5eeea8b016eb6b5ea47424e83f0d4bd9c")
    http, check = dst / "http", dst / "check"
    subprocess.run([sys.executable, "-IB", live / "http04.py", http], check=True, stdout=subprocess.PIPE)
    check.mkdir(exist_ok=False)
    for name in ["go.mod", "go.sum"]:
        write(check / name, read(http / name))
    for folder, name, src in ((http, "leaf.go", http), (check, "main.go", root / "kernel")):
        text = read(src / name)
        text = once(text, "if len(spec.Maps) != 2", """h := spec.Maps["trg32_health"]
    if h == nil || h.Type != ebpf.Hash || h.Flags != 128 || h.MaxEntries != 1 ||
        h.KeySize != 4 || h.ValueSize != 8 || len(spec.Maps) != 3""")
        if folder == check:
            text = once(text, 'receipt["stage"] = "attached_self_only"',
                        'step = "health"\n    fail(localChecks(c, st.Ino, receipt))\n    receipt["stage"] = "attached_self_only"')
            write(check / "local.go", read(HERE / "local.go"))
        write(folder / name, text)
        docker = read(src / "Dockerfile")
        docker = docker[docker.index("FROM docker.io/library/golang:"):]
        docker = once(docker, "COPY --from=native /trg31.o /work/trg31.o", "COPY trg31.o ./")
        if folder == http:
            docker = once(once(docker, "web.go web_test.go", "web.go web_test.go health.go"), OLD_ELF, pin)
        if folder == check:
            docker = once(docker, "main.go ./", "main.go local.go ./")
        if acr and folder == check:
            for name in ("guard.c", "guard_test.c"):
                write(check / name, read(dst / name))
            for name in ("compiler.sh", "compile.sh"):
                write(check / name, read(HERE / name))
            docker = once(docker, "COPY trg31.o ./", """ENV CLANG=/tools/usr/lib/llvm-15/bin/clang
COPY compiler.sh ./
RUN bash compiler.sh
COPY guard.c guard_test.c compile.sh ./
RUN LD_LIBRARY_PATH=/tools/usr/lib/x86_64-linux-gnu:/tools/lib/x86_64-linux-gnu:/tools/usr/lib/llvm-15/lib sh compile.sh /work""")
            docker = once(docker, "FROM scratch", "FROM scratch\nCOPY --from=build /work/trg31.o /trg31.o")
        elif acr:
            docker = "ARG REGISTRY\nARG CHECKER\nFROM ${REGISTRY}/trg/leaf@${CHECKER} AS native\n" + docker
            docker = once(docker, "COPY trg31.o ./", "ARG ELF\nCOPY --from=native /trg31.o /work/trg31.o")
        elif folder == check:
            docker = once(docker, "RUN go mod download", f'RUN echo "{pin}  trg31.o" | sha256sum --quiet -c - && go mod download')
        write(folder / "Dockerfile", docker)
        if not acr:
            (folder / "trg31.o").write_bytes(binary)
    web = read(http / "web.go")
    web = once(web, "Control: bindPort(src, x)", "Control: hp.bind(src, dst, flow, id, x)")
    web = once(web, "dc := net.Dialer", """hp := healthProbe{deadline: uint64(nano(unix.CLOCK_BOOTTIME) + timeout - (mono() - begin))}
    defer hp.retire(x)
    dc := net.Dialer""")
    web = once(web, 'log("guard",', 'healthPorts = g.obj.Maps["trg32_health"]\n        log("guard",')
    write(http / "web.go", web)
    write(http / "health.go", read(HERE / "health.go"))
    print("ELF", pin)


def edition(root, dst, checker, image, elf):
    pin = elf or sha256((dst / "trg31.o").read_bytes()).hexdigest()
    if not re.fullmatch("[0-9a-f]{64}", pin):
        raise ValueError("invalid ELF pin")
    if (len({pin, checker, image}) != 3 or pin == OLD_ELF or checker == OLD_CHECK or image == OLD_HTTP
            or not all(re.fullmatch("sha256:[0-9a-f]{64}", s or "") for s in (checker, image))):
        raise ValueError("need distinct manifest digests for both new images")
    for folder in (() if elf else ("check", "http")):
        if sha256((dst / folder / "trg31.o").read_bytes()).hexdigest() != pin:
            raise ValueError("ELF differs across images")
    out = dst / "edition"
    out.mkdir(exist_ok=False)
    verifier = Path("trg-3-1-ebpf-enforcement/lecture/verifier")
    (dst / verifier).mkdir(parents=True, exist_ok=False)
    for name in ("probe.py", "evidence.py", "verify.py"):
        write(dst / verifier / name, read(root.parent / verifier / name))
    probe = Path("neuvector/adapter/probe.py")
    write(out / probe, read(root / probe))
    for folder in ("neuvector", "neuvector/live", "neuvector/install", "pilot/contribution",
                   "pilot/contribution/combined", "pilot/scoped"):
        for path in (root / folder).iterdir():
            if path.is_file() and not path.name.startswith(".") and path.suffix in (".py", ".sh", ".json"):
                write(out / folder / path.name, read(path))
    write(out / "kernel/check.sh", read(root / "kernel/check.sh"))
    for name in ("kernel/check.sh", "pilot/scoped/run.sh", "pilot/contribution/replay.py"):
        expected = ("local_blocked", "health_ok", "other_port_blocked", "stale_blocked")
        if name.endswith(".py"):
            marker = 'r["stage"]=="attached_self_only"'
            rule = " and ".join(f'r["{k}"] is True' for k in expected)
        else:
            obj = "$log" if name.startswith("kernel") else ".receipt"
            marker = obj + '.stage=="attached_self_only"'
            rule = " and ".join(f"{obj}.{k}==true" for k in expected)
        write(out / name, once(read(out / name), marker, marker + " and " + rule))
    arm = out / "neuvector/live/arm.py"
    for old, new, names in [
        (OLD_ELF, pin, ("pilot/scoped/render.py", "pilot/scoped/run.sh", "neuvector/live/pair.py",
                        "pilot/contribution/replay.py", "kernel/check.sh")),
        (OLD_CHECK, checker, ("pilot/scoped/run.sh", "pilot/contribution/replay.py", "kernel/check.sh")),
        (OLD_HTTP, image, ("neuvector/live/arm.py", "neuvector/live/read_live.py", "pilot/contribution/render.py"))
    ]:
        for name in names:
            write(out / name, once(read(out / name), old, new))
    for name in ("pilot/scoped/render.py", "pilot/scoped/run.sh"):
        old = sha256(read(root / name).encode()).hexdigest()
        new = sha256(read(out / name).encode()).hexdigest()
        write(arm, once(read(arm), old, new))
    print("ELF", pin, "check", checker, "HTTP", image)


if __name__ == "__main__":
    os.umask(0o077)
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("step", choices=("sources", "contexts", "acr", "edition"))
    cli.add_argument("out", type=Path)
    cli.add_argument("--root", type=Path, default=HERE.parents[2])
    cli.add_argument("--checker")
    cli.add_argument("--http")
    cli.add_argument("--elf")
    a = cli.parse_args()
    if a.step == "edition":
        edition(a.root.resolve(), a.out.resolve(), a.checker, a.http, a.elf)
    elif a.step == "acr":
        contexts(a.root.resolve(), a.out.resolve(), True)
    else:
        globals()[a.step](a.root.resolve(), a.out.resolve())
