// Package trgtrace records selected fields only. No raw objects, URLs, headers or tokens.
package trgtrace

import (
	"context"
	"encoding/json"
	"golang.org/x/sys/unix"
	"os"
	"strconv"
	"sync/atomic"
	"time"
)

type key int

var count atomic.Uint64
var cf, sf *os.File

func open(name string) *os.File {
	p := os.Getenv(name)
	if p == "" {
		return nil
	}
	f, err := os.OpenFile(p, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0600)
	if err != nil {
		panic("trace file unavailable")
	}
	return f
}
func init() { cf = open("TRG_COLLECTOR"); sf = open("TRG_STATUS") }
func write(f *os.File, m map[string]any) {
	if f == nil {
		return
	}
	b, err := json.Marshal(m)
	if err != nil {
		panic("trace encode")
	}
	if _, err = f.Write(append(b, '\n')); err != nil {
		panic("trace write")
	}
}
func Mono() int64 {
	var t unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &t); err != nil {
		panic("clock")
	}
	return t.Nano()
}
func Rec(ctx context.Context) context.Context {
	return context.WithValue(ctx, key(0), strconv.Itoa(os.Getpid())+"-"+strconv.FormatUint(count.Add(1), 10))
}
func ID(ctx context.Context) string      { s, _ := ctx.Value(key(0)).(string); return s }
func Request(ctx context.Context) string { s, _ := ctx.Value(key(1)).(string); return s }

type Call struct {
	data map[string]any
	id   string
}

func Begin(ctx context.Context, ref, strategy, source string) *Call {
	id := ID(ctx) + "-" + strconv.FormatUint(count.Add(1), 10)
	return &Call{map[string]any{"request_id": id, "reconcile_id": ID(ctx), "artifact_ref": ref, "strategy": strategy, "source_type": source, "start_mono_ns": Mono(), "start_ns": time.Now().UnixNano()}, id}
}
func (c *Call) Context(ctx context.Context) context.Context {
	return context.WithValue(ctx, key(1), c.id)
}
func (c *Call) Inc(fn func()) {
	c.data["increment_ns"] = time.Now().UnixNano()
	c.data["increment_mono_ns"] = Mono()
	fn()
	c.data["increment_done_mono_ns"] = Mono()
}
func (c *Call) Done(failed bool) {
	c.data["end_mono_ns"] = Mono()
	c.data["end_ns"] = time.Now().UnixNano()
	c.data["failed"] = failed
	write(cf, c.data)
}
func Status(ctx context.Context, phase, uid, name, rv, state, action string, failed bool) {
	write(sf, map[string]any{"reconcile_id": ID(ctx), "phase": phase, "uid": uid, "name": name, "resource_version": rv, "state": state, "action": action, "failed": failed, "utc_ns": time.Now().UnixNano(), "mono_ns": Mono()})
}
