package main

import (
	"strings"
	"testing"
)

func TestHint32Agent(t *testing.T) {
	const rec = `{"type":"MODIFIED","object":{"metadata":{"name":"trg31-decision","namespace":"lab"},"data":{"state":"REVOKED","operational":"pending"}}}`
	ch := make(chan uint64, 1)
	for _, x := range []string{"{", "{}", strings.ReplaceAll(rec, "lab", "other"), strings.ReplaceAll(rec, "REVOKED", "TRUSTED"), strings.ReplaceAll(rec, "trg31-decision", "other"), strings.ReplaceAll(rec, "MODIFIED", "ERROR")} {
		decodeHints32(strings.NewReader(x), "lab", ch, func() uint64 { return 123 })
		if len(ch) != 0 {
			t.Fatal("unexpected wake")
		}
	}
	decodeHints32(strings.NewReader(rec+rec), "lab", ch, func() uint64 { return 234 })
	if len(ch) != 1 || <-ch != 234 {
		t.Fatal("not coalesced")
	}
}
