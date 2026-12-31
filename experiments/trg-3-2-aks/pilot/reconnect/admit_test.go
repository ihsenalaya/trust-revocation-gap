package main

import "testing"

func TestAgeAndEpoch(t *testing.T) {
	for _, x := range []struct {
		flow       string
		age        int64
		epoch      uint64
		live       bool
		activation int64
		want       string
	}{
		{"in_keep", 1, 0, true, 9, "fresh"},
		{"in_keep", 12, 0, true, 11, "target_epoch"},
		{"in_new", 1, 0, false, 3, "target_epoch"},
		{"out_keep", timeout - 1, 4, false, 0, "fresh"},
		{"out_keep", timeout, 4, false, 0, "deadline"},
		{"out_keep", 201430000, 0, false, 0, "deadline"},
		{"in_keep", 12435430000, 0, true, 12, "deadline"},
		{"out_new", 1, 0, false, 0, "source_epoch"},
		{"out_keep", 1, 0, false, 0, "source_epoch"},
		{"control_keep", 1, 0, false, 0, "fresh"},
		{"control_new", 1, 7, false, 0, "unexpected_epoch"},
	} {
		f := fresh{seen: map[string]int{}}
		got := f.check(x.flow, 3, 10, 10+timeout, 10+x.age, x.epoch, x.live, x.activation)
		if got != x.want {
			t.Fatalf("%v got %s", x, got)
		}
	}
}

func TestCounterAndRenew(t *testing.T) {
	f := fresh{seen: make(map[string]int)}
	step := func(flow string, n int, e uint64, want string) {
		if s := f.check(flow, n, 10, 10+timeout, 11, e, true, 9); s != want {
			t.Fatalf("%s/%d got %s", flow, n, s)
		}
	}
	step("out_keep", 1, 3, "fresh")
	step("out_keep", 1, 3, "duplicate_or_old")
	step("out_keep", 0, 3, "duplicate_or_old")
	step("out_new", 1, 2, "source_epoch")
	step("out_keep", 2, 4, "fresh")
	step("control_keep", 0, 0, "fresh")
	step("out_keep", 3, 0, "source_epoch")
	step("out_keep", 4, 6, "fresh")
}

func TestTruncatedOrExtendedDeadline(t *testing.T) {
	f := fresh{seen: make(map[string]int)}
	if f.check("out_keep", 0, 10, 10+timeout+1, 11, 1, true, 9) != "deadline" ||
		f.check("out_keep", 1, 10, 9, 11, 1, true, 9) != "deadline" ||
		f.check("out_keep", 2, 10, 10+timeout, 9, 1, true, 9) != "deadline" {
		t.Fatal("deadline metadata")
	}
}
