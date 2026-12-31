// SPDX-License-Identifier: Apache-2.0
package main

import (
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

// This type is used only by the single sender owning each persistent flow.
// No dialing or payload replay is available here.
type answer2 struct {
	Flow, ID, Result string
	Seq              int
	Sent, Received   int64
}
type reader2 struct {
	ack  [count]chan answer2
	done chan struct{}
	once sync.Once
	stop func()
	err  error
}

func decode2(raw []byte, flow, id string, next int, read int64) (answer2, error) {
	var a answer2
	var tag string
	_, err := fmt.Sscanln(string(raw), &tag, &a.Flow, &a.Seq, &a.Sent, &a.ID, &a.Result)
	if err != nil || tag != run || a.Flow != flow || a.Seq != next || a.Seq >= count ||
		a.Sent <= 0 || a.Sent > read || a.ID != id || (a.Result != "accepted" && a.Result != "stale") {
		return a, bad
	}
	a.Received = read
	return a, nil
}

func readerFor2(c *stream, flow, id string, t int64) *reader2 {
	r := &reader2{done: make(chan struct{}), stop: func() { _ = c.c.Close() }}
	for i := range r.ack {
		r.ack[i] = make(chan answer2, 1)
	}
	go func() {
		defer close(r.done)
		for i := 0; i < count; i++ {
			raw, e := c.rd.ReadSlice('\n')
			if e != nil {
				if len(raw) != 0 {
					r.err = bad
				} else {
					r.err = e
				}
				return
			}
			at := mono()
			a, e := decode2(raw, flow, id, i, at)
			if e != nil {
				r.err = e
				return
			}
			r.ack[i] <- a // one buffered position per original message, never another reader
			kind := "keep_ack"
			if at >= t+int64(i)*period+timeout {
				kind = "late"
			}
			log(kind, data{"flow": flow, "seq": i, "sent_ns": a.Sent, "reply_ns": at, "result": a.Result})
			// In particular, do not stop reading between the 130 ms deadline
			// and the next 200 ms slot. Do not send an extra request.
		}
	}()
	return r
}

func (r *reader2) close() {
	r.once.Do(r.stop)
	<-r.done
}

// Record completion before instrumentation. TCP_INFO counters describe a
// socket, not an individual packet, frame, drop reason or policy.
type sample2 struct {
	Begin                                          int64
	End                                            int64
	OK                                             bool
	Cookie                                         uint64
	State, Backoff, Retries                        uint8
	RTOus, Unacked, Retrans, TotalRetrans, NotSent uint32
	BytesAcked                                     uint64
}

func observe2(conn net.Conn) (s sample2) {
	s.Begin = mono()
	defer func() { s.End = mono() }()
	tcp, ok := conn.(*net.TCPConn)
	if !ok {
		return
	}
	raw, e := tcp.SyscallConn()
	if e != nil {
		return
	}
	e = raw.Control(func(fd uintptr) {
		cookie, err := unix.GetsockoptUint64(int(fd), unix.SOL_SOCKET, unix.SO_COOKIE)
		if err != nil || cookie == 0 {
			return
		}
		info, err := unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO)
		if err != nil {
			return
		}
		s.Cookie = cookie
		s.State, s.Backoff, s.Retries = info.State, info.Backoff, info.Retransmits
		s.RTOus, s.Unacked, s.Retrans = info.Rto, info.Unacked, info.Retrans
		s.TotalRetrans, s.NotSent, s.BytesAcked = info.Total_retrans, info.Notsent_bytes, info.Bytes_acked
		s.OK = true
	})
	if e != nil {
		s.OK = false
	}
	return
}

// This is the same byte representation as fmt.Fprintln in fresh-1.
// One write only; a short write is a recorded failure.
func write2(dst io.Writer, v data, flow, id string, n int, sent, end int64, epoch uint64) error {
	request := fmt.Sprintln(run, flow, n, sent, id, end, epoch)
	before := mono()
	wrote, e := io.WriteString(dst, request)
	after := mono()
	v["write_lo_ns"], v["write_hi_ns"] = before, after
	v["write_size"], v["write_count"], v["write_ok"] = len(request), wrote, e == nil && wrote == len(request)
	if e == nil && wrote != len(request) {
		return io.ErrShortWrite
	}
	return e
}

func (r *reader2) receive(v data, n int, sent, end int64) {
	v["stage"] = "read"
	v["status"] = "timeout"
	timer := time.NewTimer(time.Duration(max(int64(0), end-mono())))
	defer timer.Stop()
	var a answer2
	select {
	case a = <-r.ack[n]:
	case <-r.done:
		select {
		case a = <-r.ack[n]:
		default:
			if r.err != nil {
				v["status"] = status(r.err)
			} else {
				v["status"] = "wrong"
			}
			return
		}
	case <-timer.C:
		return
	}
	if a.Seq != n || a.Sent != sent {
		v["status"] = "wrong"
		return
	}
	delivered := mono()
	v["consumed_ns"] = delivered
	if a.Received >= end || delivered >= end {
		return
	}
	delete(v, "stage")
	v["reply_ns"] = a.Received
	v["status"] = "ok"
	if a.Result != "accepted" {
		v["status"] = "stale"
	}
}

type session2 struct {
	stream *stream
	reader *reader2
}

func (s *session2) attempt(flow, ip, id string, n int, origin int64) {
	t := origin + int64(n)*period
	wait(t)
	begin := mono()
	end := t + timeout
	v := data{"flow": flow, "seq": n, "scheduled_ns": t, "start_ns": begin, "server": id, "status": "gap", "generation": generation.Load()}
	defer func() {
		v["end_ns"] = mono()
		if s.stream != nil {
			v["tcp_after"] = observe2(s.stream.c)
		}
		log("probe", v)
	}()
	if begin >= end {
		return
	}
	if n == 0 {
		c, e := connect(ip, time.Duration(end-begin))
		if e != nil {
			v["status"] = status(e)
			v["stage"] = "connect"
			return
		}
		s.stream = c
		s.reader = readerFor2(c, flow, id, origin)
	}
	if s.stream == nil {
		v["status"] = "missing_socket"
		return
	}
	c := s.stream
	v["opened_ns"], v["port"] = c.opened, c.port
	if c.c.SetWriteDeadline(time.Now().Add(time.Duration(end-mono()))) != nil {
		v["status"] = "error"
		return
	}
	sent, bt, epoch := dispatchStamp()
	v["sent_ns"], v["sent_boot_ns"], v["source_epoch"], v["deadline_ns"] = sent, bt, epoch, end
	if e := write2(c.c, v, flow, id, n, sent, end, epoch); e != nil {
		v["status"] = status(e)
		if e == io.ErrShortWrite {
			v["status"] = "partial"
		}
		v["stage"] = "write"
		return
	}
	s.reader.receive(v, n, sent, end)
}
func continuous2(flow, ip, id string, t int64) {
	var s session2
	for n := 0; n < count; n++ {
		s.attempt(flow, ip, id, n, t)
	}
	if s.reader != nil {
		s.reader.close()
		if s.reader.err == bad {
			log("error", data{"cause": "invalid_keep_reply"})
		}
	}
}
