package main

import "testing"

func TestRVWatch(t *testing.T) {
	empty := rvHooks{{names[0], 0, 0}, {names[1], 0, 0}}
	for _, both := range []rvHooks{
		{{names[0], 8, 5}, {names[1], 9, 6}},
		{{names[0], 8, 0}, {names[1], 9, 0}},
	} {
		one, second := empty, empty
		one[0] = both[0]
		second[1] = both[1]
		var w rvWatch
		for i, s := range []rvHooks{empty, one, both, both, second, empty, empty, empty} {
			want := ""
			if i == 2 {
				want = "attached"
			}
			if i == 7 {
				want = "detached"
			}
			if label, err := w.observe(s); err != nil || label != want {
				t.Fatal(i, label, err)
			}
		}
		if _, err := w.observe(both); err == nil {
			t.Fatal("reattached")
		}
	}
}
func TestRVIncorrect(t *testing.T) {
	empty := rvHooks{{names[0], 0, 0}, {names[1], 0, 0}}
	ok := rvHooks{{names[0], 8, 5}, {names[1], 9, 6}}
	one := empty
	one[0] = ok[0]
	for _, bad := range []rvHooks{
		{{names[0], 8, 5}, {names[1], 9, 7}},
		{{names[0], 8, 5}, {names[1], 10, 6}},
		{{names[0], 8, 5}, {names[1], 0, 6}},
		{{names[1], 8, 5}, {names[0], 9, 6}},
	} {
		var w rvWatch
		if _, e := w.observe(ok); e != nil {
			t.Fatal(e)
		}
		if _, e := w.observe(bad); e == nil {
			t.Fatal(bad)
		}
	}
	var w rvWatch
	if _, e := w.observe(one); e != nil {
		t.Fatal(e)
	}
	if _, e := w.observe(empty); e == nil {
		t.Fatal("partial cycle")
	}
}
