// SPDX-License-Identifier: Apache-2.0
package controller

import (
	"testing"
	"time"
)

func TestAdaptive88Window(t *testing.T) {
	const ms = time.Millisecond
	start := time.Now()
	checked := start.Add(12 * ms)
	for _, tc := range []struct {
		left, fallback, expected time.Duration
	}{
		{0, time.Second, time.Second},
		{-1, time.Second, time.Second},
		{1, time.Second, 12*ms+1},
		{30*ms, time.Second, 42*ms},
		{999*ms, time.Second, 1011*ms},
		{time.Second, time.Second, time.Second},
		{8750*ms, 8750*ms, 8750*ms},
		{5750*ms, 5750*ms, 5750*ms},
		{50*ms, 250*ms, 250*ms},
	} {
		due := checked.Add(tc.left).Round(0)
		if got := window88Delay(start, checked, due, tc.fallback); got != tc.expected {
			t.Fatal("residual", tc, got)
		}
		for _, invalid := range []time.Time{{}, checked.Add(1), checked.Add(-10*time.Second)} {
			if window88Delay(invalid, checked, due, tc.fallback) != tc.fallback {
				t.Fatal("unanchored time altered")
			}
		}
	}
}
