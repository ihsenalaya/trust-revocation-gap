"""Read only exact TRG names. No discovery, directory listing or BPF syscall."""
import hashlib
import json
import os
import re
import stat
import time

ROOT = "/trg-read-only"
NAMES = tuple("trg32-pilot-c-%02d" % n for n in range(1, 23))

def need(ok):
    if not ok:
        raise ValueError("unverified")

def mount(fd):
    with open("/proc/self/mountinfo", encoding="ascii") as f:
        lines = [row.split() for row in f if row.split()[4] == ROOT]
    need(len(lines) == 1)
    row = lines[0]
    dev = os.fstat(fd).st_dev
    need(row[2] == "%d:%d" % (os.major(dev), os.minor(dev)))
    need(row[3] == "/" and row[row.index("-") + 1] == "bpf")
    need("ro" in row[5].split(",") and "rw" not in row[5].split(","))
    need(os.fstatvfs(fd).f_flag & os.ST_RDONLY)
    return row[0], row[2]

def sample(fd):
    result = []
    for name in NAMES:
        try:
            s = os.stat(name, dir_fd=fd, follow_symlinks=False)
        except FileNotFoundError:
            result.append((name, None))
        else:
            result.append((name, (s.st_dev, s.st_ino, s.st_mode, s.st_ctime_ns)))
    return result

def run():
    with open("/proc/sys/kernel/random/boot_id", encoding="ascii") as f:
        boot = f.read().strip()
    need(re.fullmatch("[a-f0-9-]{36}", boot) and boot == os.environ["TRG_BOOT"])
    with open("/proc/self/status", encoding="ascii") as f:
        status = dict(row.rstrip().split(":", 1) for row in f)
    for k in ("CapEff", "CapPrm", "CapBnd", "CapAmb", "CapInh"):
        need(int(status[k], 16) == 0)
    need(int(status["NoNewPrivs"]) == 1)
    fd = os.open(ROOT, os.O_DIRECTORY | os.O_PATH | os.O_CLOEXEC | os.O_NOFOLLOW)
    try:
        start = time.time_ns()
        m = mount(fd)
        one = sample(fd)
        time.sleep(1)
        two = sample(fd)
        need(mount(fd) == m and one == two)
        end = time.time_ns()
        need(end >= start)
        present = [name for name, metadata in one if metadata is not None]
        return dict(version="trg-bpffs-read-1", start_ns=start, end_ns=end,
                    boot_checked=True, fs="bpf", readonly=True, samples=2,
                    paths=len(NAMES), present=present, absent=len(NAMES)-len(present),
                    stable=True, sha256=hashlib.sha256(json.dumps(one).encode()).hexdigest())
    finally:
        os.close(fd)

if __name__ == "__main__":
    try:
        print(json.dumps(run(), separators=(",", ":")))
    except (OSError, ValueError, KeyError) as e:
        print(json.dumps(dict(error=type(e).__name__, errno=getattr(e, "errno", None))))
        raise SystemExit(2)
