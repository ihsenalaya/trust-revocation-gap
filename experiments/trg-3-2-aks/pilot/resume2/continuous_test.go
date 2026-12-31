// SPDX-License-Identifier: Apache-2.0
package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"testing"
	"time"
)

type short2 struct{ count int }

func (s *short2) Write(b []byte) (int, error) { s.count++; return len(b) - 1, nil }

func TestWriteOnce2(t *testing.T) {
	var b bytes.Buffer
	v := data{}
	if write2(&b, v, "in_keep", "peer", 33, 110, 210, 0) != nil || v["write_ok"] != true ||
		v["write_count"] != b.Len() || b.String() != fmt.Sprintln(run, "in_keep", 33, 110, "peer", 210, 0) {
		t.Fatal(v)
	}
	short := &short2{}
	if write2(short, v, "in_keep", "peer", 33, 110, 210, 0) != io.ErrShortWrite || v["write_ok"] != false || short.count != 1 {
		t.Fatal(v)
	}
}
func TestLate2(t *testing.T) {
	r := &reader2{done: make(chan struct{})}
	r.ack[2] = make(chan answer2, 1)
	now := mono()
	for _, a := range []answer2{{Seq: 2, Sent: 1, Received: now + timeout, Result: "accepted"}, {Seq: 2, Sent: 1, Received: now + timeout + 1, Result: "accepted"}} {
		v := data{}
		r.ack[2] <- a
		r.receive(v, 2, 1, now+timeout)
		if v["status"] != "timeout" || v["reply_ns"] != nil {
			t.Fatal(v)
		}
	}
}

func TestParse2(t *testing.T) {
	old := run
	defer func() { run = old }()
	run = "unit"
	good := []byte("unit in_keep 1 4 peer accepted\n")
	if _, e := decode2(good, "in_keep", "peer", 1, 5); e != nil {
		t.Fatal(e)
	}
	for _, p := range []string{"unit in_keep 0 4 peer accepted", "unit in_keep 1 4 stranger accepted", "unit out_keep 1 4 peer accepted", "unit in_keep 1 4 peer bogus", "unit in_keep 1 7 peer accepted"} {
		if _, e := decode2([]byte(p+"\n"), "in_keep", "peer", 1, 5); e == nil {
			t.Fatal("unexpected reply", p)
		}
	}
}
func TestNoReopen2(t *testing.T) {
	oldRun, oldOut, oldEvent := run, stdout, event
	defer func() { run, stdout, event = oldRun, oldOut, oldEvent }()
	run = "case"
	var logs bytes.Buffer
	stdout = json.NewEncoder(&logs)
	a, b := net.Pipe()
	defer b.Close()
	if err := b.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	now := mono()
	s := &stream{a, bufio.NewReader(a), 888, now}
	r := readerFor2(s, "out_keep", "peer", now-2*period)
	defer r.close()
	// Work entirely in memory. Arrival #0 has no waiter. #1 and #2 must
	// be parsed without a read request, without blocking on the first answer.
	for i := 0; i < 3; i++ {
		if _, err := fmt.Fprintln(b, run, "out_keep", i, now, "peer", "stale"); err != nil {
			t.Fatal(err)
		}
	}
	v := data{}
	r.receive(v, 2, now, now+timeout)
	if v["status"] != "stale" || len(r.ack[0]) != 1 || len(r.ack[1]) != 1 {
		t.Fatal(v)
	}
	r.close()
	if bytes.Count(logs.Bytes(), []byte("\"event\":\"late\"")) != 2 || bytes.Count(logs.Bytes(), []byte("\"event\":\"keep_ack\"")) != 1 {
		t.Fatal(logs.String())
	}
}
