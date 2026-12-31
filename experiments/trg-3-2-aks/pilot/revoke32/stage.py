"""Add an authenticated revocation wake-up to a disposable C21 Go module."""
from pathlib import Path

HERE = Path(__file__).resolve().parent


def once(text, needle, replacement):
    if text.count(needle) != 1:
        raise ValueError("unexpected agent input: " + needle[:50])
    return text.replace(needle, replacement)


def stage():
    path = Path("main.go")
    for marker in ("wake.go", "agent32.go", "pilot32renew3.go", "internal/fence32/fence.go"):
        if not Path(marker).is_file():
            raise ValueError("not a projected C21 module")
    source = path.read_text()
    start = "\tdue32 := firstSlot32(time.Now())"
    source = once(source, start, """\twatchCtx, stopWatch := context.WithCancel(ctx)
\tdefer stopWatch()
\twake := make(chan uint64, 1)
\tgo s.api.watchWithdrawals(watchCtx, s.proof.authority, wake)
""" + start)
    # Preserve the existing timer anchor and regular cycle. An early cycle
    # runs on the same goroutine and cannot turn a notification into a grant.
    marker = "\t\tstage = \"run.cycle\""
    source = once(source, marker, "\t\tlastStart := mono()\n" + marker)
    old = """\t\tselect {
\t\tcase <-ctx.Done():
\t\t\treturn nil
\t\tcase <-tick.C:
\t\t\tnow32 := time.Now()
\t\t\tdue32 = advanceSlot32(due32, now32)
\t\t\ttick.Reset(time.Until(due32))
\t\t}"""
    new = """\twaitRegular:
\t\tfor {
\t\t\tselect {
\t\t\tcase <-ctx.Done():
\t\t\t\treturn nil
\t\t\tcase stamp := <-wake:
\t\t\t\tif stamp <= lastStart || !time.Now().Before(due32) || ctx.Err() != nil {
\t\t\t\t\tcontinue
\t\t\t\t}
\t\t\t\tlastStart = mono()
\t\t\t\tearly, done := context.WithTimeout(ctx, 2500*time.Millisecond)
\t\t\t\te = s.cycle(early)
\t\t\t\tdone()
\t\t\t\tif e != nil {
\t\t\t\t\treturn e
\t\t\t\t}
\t\t\tcase <-tick.C:
\t\t\t\tnow32 := time.Now()
\t\t\t\tdue32 = advanceSlot32(due32, now32)
\t\t\t\ttick.Reset(time.Until(due32))
\t\t\t\tbreak waitRegular
\t\t\t}
\t\t}"""
    source = once(source, old, new)
    names = ("watch.go", "watch_test.go")
    if any(Path(name).exists() for name in names):
        raise ValueError("watch already staged")
    for name in names:
        with Path(name).open("xb") as f:
            f.write((HERE / name).read_bytes().replace(b"\r\n", b"\n"))
    path.write_bytes(source.encode())


if __name__ == "__main__":
    stage()
