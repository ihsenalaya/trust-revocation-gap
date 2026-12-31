// Auxiliary unit test only. No listener, no kernel hook or real network.
package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"testing"
	"time"
)

type syntheticAddr struct{ net.Conn }

func (s syntheticAddr) RemoteAddr() net.Addr { return &net.TCPAddr{Port: 12345} }

func TestSameSocketFiveDecisions(t *testing.T) {
	oldRun, oldPod, oldRole, oldOut, oldEvent, oldGate := run, pod, role, stdout, event, gate
	defer func() { run, pod, role, stdout, event, gate = oldRun, oldPod, oldRole, oldOut, oldEvent, oldGate }()
	gate = fresh{seen: make(map[string]int)}
	run, pod, role = "test", "peer", "witness"
	var buf bytes.Buffer
	stdout = json.NewEncoder(&buf)
	a, b := net.Pipe()
	done := make(chan error, 1)
	go func() { done <- safeFrame(syntheticAddr{a}, bufio.NewReaderSize(a, 512)) }()
	r := bufio.NewReader(b)
	for i, x := range []struct {
		epoch uint64
		age   int64
		want  string
	}{
		{1, 0, "accepted"}, {0, 0, "stale"}, {1, timeout + 1, "stale"}, {3, 0, "accepted"}, {1, 0, "stale"},
	} {
		sent := mono() - x.age
		b.SetDeadline(time.Now().Add(2 * time.Second))
		if _, e := fmt.Fprintln(b, run, "out_keep", i, sent, pod, sent+timeout, x.epoch); e != nil {
			t.Fatal(e)
		}
		want := fmt.Sprintln(run, "out_keep", i, sent, pod, x.want)
		got, e := r.ReadString('\n')
		if e != nil || got != want {
			t.Fatalf("frame %d: %s (%v)", i, got, e)
		}
	}
	b.Close()
	<-done
	if bytes.Count(buf.Bytes(), []byte("\n")) != 5 {
		t.Fatal("missing receive records")
	}
}
