package trgtrace

import (
	"context"
	"encoding/json"
	"os"
	"testing"
)

func TestTrace(t *testing.T) {
	ctx := Rec(context.Background())
	if ID(ctx) == "" || ID(Rec(ctx)) == ID(ctx) {
		t.Fatal("identity")
	}
	f, e := os.CreateTemp(t.TempDir(), "events")
	if e != nil {
		t.Fatal(e)
	}
	old := cf
	defer func() { cf = old; _ = f.Close() }()
	cf = f
	c := Begin(ctx, "artifact", "Adaptive", "ControlledEvidence")
	if Request(c.Context(ctx)) != c.id || ID(c.Context(ctx)) != ID(ctx) {
		t.Fatal("links")
	}
	n := 0
	c.Inc(func() { n++ })
	c.Done(false)
	b, e := os.ReadFile(f.Name())
	if e != nil {
		t.Fatal(e)
	}
	var item map[string]any
	if json.Unmarshal(b, &item) != nil || item["failed"] != false || item["request_id"] != c.id || n != 1 {
		t.Fatal("increment")
	}
	times := []string{"start_mono_ns", "increment_mono_ns", "increment_done_mono_ns", "end_mono_ns"}
	for i := 1; i < len(times); i++ {
		if item[times[i]].(float64) < item[times[i-1]].(float64) {
			t.Fatal("reversed timings")
		}
	}
}
