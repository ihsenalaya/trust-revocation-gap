//go:build linux

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"testing"
	"time"

	"trg31/agent/internal/fence32"
)

func TestWithdrawals32(t *testing.T) {
	_, _, r, _, cfg, journal, signer := authorityFixture(t)
	revoke := func(g uint64) cm {
		t.Helper()
		var rec fence32.Record
		if err := json.Unmarshal([]byte(r.Record), &rec); err != nil {
			t.Fatal(err)
		}
		rec.Generation = g
		rec.State, rec.Action = "REVOKED", "quarantine"
		now := time.Now().UTC()
		rec.Issued, rec.Decided, rec.Expires = now.Add(-time.Millisecond), now, now.Add(time.Second)
		raw, err := json.Marshal(rec)
		if err != nil {
			t.Fatal(err)
		}
		data, err := cfg.Seal(string(raw), signer, now)
		if err != nil {
			t.Fatal(err)
		}
		return cm{Metadata: journal.Metadata, Data: data}
	}
	var observed uint64
	wake := make(chan uint64, 1)
	send := func(kind string, obj cm) {
		t.Helper()
		raw, err := json.Marshal(map[string]any{"type": kind, "object": obj})
		if err != nil {
			t.Fatal(err)
		}
		readWithdrawals32(context.Background(), bytes.NewReader(raw), cfg, wake, &observed)
	}
	for _, mutate := range []func(*cm){
		func(x *cm) { x.Metadata.Namespace = "other" },
		func(x *cm) { x.Metadata.Name = "other" },
		func(x *cm) { x.Metadata.UID = uuid(88) },
		func(x *cm) { x.Metadata.ResourceVersion = "" },
		func(x *cm) { x.Metadata.DeletionTimestamp = new(string) },
		func(x *cm) { x.Metadata.OwnerReferences = []owner{{}} },
		func(x *cm) { x.Data["signature"] = "invalid" },
		func(x *cm) { x.Data["record"] += " " },
	} {
		invalid := revoke(8)
		mutate(&invalid)
		send("MODIFIED", invalid)
	}
	for _, kind := range []string{"DELETED", "ERROR", "BOOKMARK"} {
		send(kind, revoke(8))
	}
	readWithdrawals32(context.Background(), bytes.NewBufferString("{"), cfg, wake, &observed)
	if len(wake) != 0 || observed != 0 {
		t.Fatal("invalid information awakened the agent")
	}
	send("ADDED", journal)
	send("MODIFIED", revoke(3))
	if len(wake) != 0 || observed != 4 {
		t.Fatal("trusted or stale record awakened the agent")
	}
	send("MODIFIED", revoke(5))
	send("MODIFIED", revoke(6))
	if observed != 6 || len(wake) != 1 || <-wake == 0 {
		t.Fatal("missing or unbounded notifications")
	}
	send("ADDED", revoke(6))
	if len(wake) != 0 {
		t.Fatal("reconnection replay")
	}
	send("ADDED", revoke(7))
	if observed != 7 || len(wake) != 1 {
		t.Fatal("reconnection lost a withdrawal")
	}
}
