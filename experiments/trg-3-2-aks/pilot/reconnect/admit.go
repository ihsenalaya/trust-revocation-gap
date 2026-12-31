// SPDX-License-Identifier: Apache-2.0
package main

import (
	"strings"
	"sync"

	"golang.org/x/sys/unix"
)

// One process per participating Pod, one launch and one sender per flow.
// This is an application decision, not a TCP filter. The sender metadata is
// cooperative. Neither endpoint treats this frame as a cryptographic proof.
var epochLock sync.Mutex
var leaseUntil uint64
var gate = fresh{seen: make(map[string]int)}

type fresh struct {
	seen      map[string]int
	latestOut uint64
}

// A dispatch in an expired epoch is still sent, with epoch zero, so a
// delayed TCP delivery cannot disappear from the observations.
func dispatchStamp() (int64, uint64, uint64) {
	epochLock.Lock()
	defer epochLock.Unlock()
	t := mono()
	b := uint64(nano(unix.CLOCK_BOOTTIME))
	if role == "target" && allowed.Load() && t >= accepted.Load() && b < leaseUntil {
		return t, b, generation.Load()
	}
	return t, b, 0
}

func (f *fresh) check(flow string, seq int, sent, end, now int64, sourceEpoch uint64,
	live bool, activation int64) string {
	if previous, exists := f.seen[flow]; exists && seq <= previous {
		return "duplicate_or_old"
	}
	f.seen[flow] = seq
	if sent <= 0 || end <= sent || end-sent > timeout || now < sent || now >= end {
		return "deadline"
	}
	if strings.HasPrefix(flow, "in_") {
		if !live || sent < activation {
			return "target_epoch"
		}
	}
	if strings.HasPrefix(flow, "out_") {
		if sourceEpoch == 0 || sourceEpoch < f.latestOut {
			return "source_epoch"
		}
		f.latestOut = sourceEpoch
	} else if sourceEpoch != 0 {
		return "unexpected_epoch"
	}
	return "fresh"
}

func decideFrame(flow string, seq int, sent, end int64, sourceEpoch uint64) (int64, uint64, uint64, string) {
	epochLock.Lock()
	defer epochLock.Unlock()
	at := mono()
	b := uint64(nano(unix.CLOCK_BOOTTIME))
	reason := gate.check(flow, seq, sent, end, at, sourceEpoch, allowed.Load() && b < leaseUntil, accepted.Load())
	return at, b, generation.Load(), reason
}
