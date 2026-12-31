"""Parallelize independent reads only in the throw-away regrant38 build."""
from pathlib import Path

root = Path("internal/controller")
if not Path(".private-stage").is_file() or not (root / "scope_idle32.go").is_file():
    raise SystemExit("use control/build.sh with the C21 inputs")


def change(src, old, new):
    if src.count(old) != 1:
        raise ValueError("unexpected staged controller at " + old[:65])
    return src.replace(old, new)


main = root / "trg31.go"
effects = root / "trg31_effects.go"
src = main.read_text()
other = effects.read_text()
src = change(src, '''	if err := c.Get(ctx, c.key(c.name), &f.ata); err != nil {
		return err
	}
	if err := c.Get(ctx, c.key(c.work), &f.dep); err != nil {
		return err
	}''', '''    // Separate destinations. Rejoin before examining any field or calling c.clock.
    // Only the two original ConfigMap reads may report a missing object.
    var anchorErr, channelErr error
    if err := reads38(ctx,
        func() error { return c.Get(ctx, c.key(c.name), &f.ata) },
        func() error { return c.Get(ctx, c.key(c.work), &f.dep) },
        func() error { anchorErr = c.Get(ctx, c.key(anchor31), &f.anchor); return nil },
        func() error { channelErr = c.Get(ctx, c.key(channel31), &f.public); return nil },
    ); err != nil {
        return err
    }''')
src = change(src, '''	for _, item := range []struct {
		name string
		cm   *core.ConfigMap
	}{{anchor31, &f.anchor}, {channel31, &f.public}} {
		err := c.Get(ctx, c.key(item.name), item.cm)''', '''    for _, item := range []struct {
        err error
        cm *core.ConfigMap
    }{{anchorErr, &f.anchor}, {channelErr, &f.public}} {
        err := item.err''')
other = change(other, '''	if err := c.List(ctx, &sets, client.InNamespace(c.ns)); err != nil {
		return nil, err
	}
	if err := c.List(ctx, &pods, client.InNamespace(c.ns)); err != nil {
		return nil, err
	}''', '''    if err := reads38(ctx,
        func() error { return c.List(ctx, &sets, client.InNamespace(c.ns)) },
        func() error { return c.List(ctx, &pods, client.InNamespace(c.ns)) },
    ); err != nil {
        return nil, err
    }''')
main.write_text(src)
effects.write_text(other)
with (root / "reads38.go").open("x") as f:
    f.write("""package controller

import (
    "context"
    "sync"
)

// No write, cache, journal, or user timestamp in this batch. Join all reads
// even after an error. The caller validates the same fences in the same order.
func reads38(ctx context.Context, reads ...func() error) error {
    if err := ctx.Err(); err != nil { return err }
    errs := make([]error, len(reads))
    var group sync.WaitGroup
    group.Add(len(reads))
    for i, read := range reads {
        go func(i int, read func() error) {
            defer group.Done()
            errs[i] = read()
        }(i, read)
    }
    group.Wait()
    for _, err := range errs {
        if err != nil { return err }
    }
    return ctx.Err()
}
""")

with (root / "reads38_test.go").open("x") as f:
    f.write("""package controller

import (
    "context"
    "errors"
    "testing"
    "time"
)

func TestTRG32Reads38(t *testing.T) {
    ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
    defer cancel()
    boom := errors.New("GET failed")
    started := make(chan struct{}, 4)
    release := make(chan struct{})
    done := make(chan error, 1)
    var finished [4]bool
    read := func(i int) func() error {
        return func() error {
            started <- struct{}{}
            if i != 0 {
                select { case <-release: case <-ctx.Done(): return ctx.Err() }
            }
            finished[i] = true
            if i == 0 { return boom }
            return nil
        }
    }
    go func() { done <- reads38(ctx, read(0), read(1), read(2), read(3)) }()
    for range finished {
        select { case <-started: case <-ctx.Done(): t.Fatal("no overlap") }
    }
    select { case <-done: t.Fatal("partial result escaped"); default: }
    close(release)
    if err := <-done; err != boom { t.Fatalf("error lost: %v", err) }
    for _, complete := range finished { if !complete { t.Fatal("reader not joined") } }
    if err := reads38(ctx, func() error { cancel(); return nil }); err != context.Canceled {
        t.Fatal("accepted after cancellation")
    }
}
""")
