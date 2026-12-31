// SPDX-License-Identifier: Apache-2.0
package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
	"trg31/agent/fence32"
)

// The signed fence rejects an older or replayed generation before this is used.
// Repeated grants are needed for a run longer than the 12 s authorization TTL.
func transition(before, after fence32.Record) bool {
	if after.State != "TRUSTED" && after.State != "REVOKED" {
		return false
	}
	if before.State == "" {
		return after.State == "TRUSTED"
	}
	if after.State == "REVOKED" {
		return !controls[run] && before.State == "TRUSTED"
	}
	return before.State == "TRUSTED" || before.State == "REVOKED"
}
func stamp() data {
	lo := mono()
	utc := time.Now().UnixNano()
	return data{"lo": lo, "utc": utc, "hi": mono()}
}
func reply(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Connection", "close")
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != "GET" || r.URL.RawQuery != "" || !r.Close {
		http.Error(w, "invalid", 400)
		return
	}
	if r.URL.Path == "/clock" && role == "timer" {
		fmt.Fprintf(w, "%d %d %d\n", mono(), time.Now().UnixNano(), mono())
		return
	}
	if r.URL.Path != "/" || role == "timer" {
		http.NotFound(w, r)
		return
	}
	log("rx", data{"peer": r.RemoteAddr, "request_id": r.Header.Get("X-Request-ID"), "generation": generation.Load()})
	fmt.Fprintln(w, pod)
}
func server() (*http.Server, error) {
	ip := localIP("POD_IP")
	if ip == "" {
		return nil, bad
	}
	s := &http.Server{Handler: http.HandlerFunc(reply), ReadHeaderTimeout: time.Second, WriteTimeout: time.Second, MaxHeaderBytes: 4096}
	s.SetKeepAlivesEnabled(false)
	for _, host := range []string{"127.0.0.1", ip} {
		l, e := net.Listen("tcp4", net.JoinHostPort(host, appPort))
		if e != nil {
			s.Close()
			return nil, e
		}
		go func() {
			if err := s.Serve(l); err != nil && !errors.Is(err, http.ErrServerClosed) {
				log("server_error", data{"cause": err.Error()})
			}
		}()
	}
	return s, nil
}
func bindPort(src string, x data) func(string, string, syscall.RawConn) error {
	return func(_, _ string, rc syscall.RawConn) error {
		ip := net.ParseIP(src).To4()
		if ip == nil {
			return bad
		}
		var err error
		e := rc.Control(func(fd uintptr) {
			addr := &unix.SockaddrInet4{}
			copy(addr.Addr[:], ip)
			if err = unix.Bind(int(fd), addr); err != nil {
				return
			}
			var s unix.Sockaddr
			s, err = unix.Getsockname(int(fd))
			if err != nil {
				return
			}
			v, ok := s.(*unix.SockaddrInet4)
			if !ok || v.Port <= 0 {
				err = bad
				return
			}
			x["source_port"] = v.Port
		})
		if e != nil {
			return e
		}
		return err
	}
}
func observe(flow, src, dst, id string, seq int, due int64) data {
	wait(due)
	begin := mono()
	utc := time.Now().UnixNano()
	tag := fmt.Sprintf("%s-%s-%d", run, flow, seq)
	x := data{"schema": "p2/1", "flow": flow, "attempt": run, "campaign": env("CAMPAIGN"), "seq": seq, "node": env("NODE_NAME"),
		"observer_uid": pod, "dest_uid": id, "clock_id": boot, "event_id": tag, "connection_id": tag,
		"source_ip": src, "dest_ip": dst, "dest_port": 8080, "source_port": nil, "timeout_ns": timeout,
		"connection": "close", "retry": 0, "method": "GET", "path": "/", "http": nil, "response_uid": nil,
		"start_mono_ns": begin, "start_utc_ns": utc, "scheduling_lag_ns": begin - due, "step": "socket"}
	finish := func(code int, msg string) data {
		x["end_utc_ns"] = time.Now().UnixNano()
		x["end_mono_ns"] = mono()
		x["rc"] = code
		x["status"] = []string{"OK", "PROBE_ERROR", "HTTP_ERROR", "IDENTITY_ERROR", "REFUSED", "TIMEOUT"}[code]
		if code == 0 {
			x["error"] = nil
		} else {
			x["error"] = msg
		}
		return x
	}
	fail := func(e error) data {
		if status(e) == "timeout" {
			return finish(5, "timeout")
		}
		if errors.Is(e, unix.ECONNREFUSED) {
			return finish(4, "refused")
		}
		return finish(1, status(e))
	}
	if begin-due > int64(50*time.Millisecond) {
		return finish(1, "late")
	}
	// Bind the unique socket before connect so that even a timed-out SYN has a known source port.
	end := time.Now().Add(time.Duration(timeout - (mono() - begin)))
	dc := net.Dialer{Deadline: end, Control: bindPort(src, x)}
	x["step"] = "connect"
	c, e := dc.Dial("tcp4", net.JoinHostPort(dst, appPort))
	if e != nil {
		return fail(e)
	}
	defer c.Close()
	if e = c.SetDeadline(end); e != nil {
		return fail(e)
	}
	x["step"] = "send"
	if _, e = fmt.Fprintf(c, "GET / HTTP/1.1\r\nHost: %s:8080\r\nConnection: close\r\nX-Request-ID: %s\r\n\r\n", dst, tag); e != nil {
		return fail(e)
	}
	x["step"] = "headers"
	r, e := http.ReadResponse(bufio.NewReader(c), &http.Request{Method: "GET"})
	if e != nil {
		return fail(e)
	}
	defer r.Body.Close()
	x["http"] = r.StatusCode
	if r.StatusCode != 200 {
		return finish(2, "status")
	}
	x["step"] = "body"
	b, e := io.ReadAll(io.LimitReader(r.Body, 129))
	if e != nil {
		return fail(e)
	}
	x["response_uid"] = strings.TrimSpace(string(b))
	if string(b) != id+"\n" {
		return finish(3, "uid")
	}
	return finish(0, "")
}
func series(flow, src, dst, id string, base int64, wg *sync.WaitGroup) {
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < count; i++ {
			v := observe(flow, src, dst, id, i, base+int64(i)*period)
			log("http", data{"row": v})
			if v["rc"] == 1 && v["error"] == "late" {
				return
			}
		}
	}()
}
func syncClock(dest string, seq int) error {
	before := stamp()
	c, e := dial(dest, appPort, 300*time.Millisecond)
	if e != nil {
		return e
	}
	defer c.Close()
	if c.SetDeadline(time.Now().Add(time.Second)) != nil {
		return bad
	}
	if _, e = fmt.Fprintf(c, "GET /clock HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", dest); e != nil {
		return e
	}
	r, e := http.ReadResponse(bufio.NewReader(c), &http.Request{Method: "GET"})
	if e != nil {
		return e
	}
	defer r.Body.Close()
	var lo, utc, hi int64
	if _, e = fmt.Fscan(r.Body, &lo, &utc, &hi); e != nil || r.StatusCode != 200 {
		return bad
	}
	after := stamp()
	log("exchange", data{"seq": seq, "before": before, "remote": data{"lo": lo, "utc": utc, "hi": hi}, "after": after})
	return nil
}
func clockRun(base int64) error {
	srv, e := server()
	if e != nil {
		return e
	}
	defer srv.Close()
	done := make(chan error, 1)
	go func() {
		if env("REF") == "1" {
			for i := 0; i < 24; i++ {
				t := base - 5e9 + int64(i)*period
				if i >= 12 {
					t = base + 82e9 + int64(i-12)*period
				}
				wait(t)
				if e := syncClock(localIP("REMOTE_IP"), i); e != nil {
					done <- e
					return
				}
			}
		}
		done <- nil
	}()
	if base-mono() < 121e9 {
		return bad
	}
	for i := 0; i < 806; i++ {
		wait(base - 120500000000 + int64(i)*period)
		log("clock", data{"seq": i, "sample": stamp()})
	}
	wait(base + 86e9)
	return <-done
}
func serve(base int64, active bool) error {
	var g guard
	var chainState chain
	if active {
		cfg, e := fence32.FromEnv(ns, env("TRG31_WORKLOAD"), env("TRG31_IMAGE"), "C")
		if e != nil || cfg.JournalName != run || cfg.Workload != "target" || !strings.HasSuffix(cfg.Image, "@"+env("IMAGE_DIGEST")) || cfg.NamespaceUID != env("NS_UID") {
			return bad
		}
		chainState.cfg = cfg
		defer g.close()
		if e = g.load(); e != nil {
			return e
		}
		if e = g.attach(); e != nil {
			return e
		}
		log("guard", data{"group": g.group, "default_deny": true})
	} else if os.Geteuid() == 0 {
		return bad
	}
	var srv *http.Server
	var workers sync.WaitGroup
	prev := ""
	sample := 0
	for mono() <= base+81e9 {
		if active {
			b, e := os.ReadFile(path)
			if e != nil && !os.IsNotExist(e) {
				return e
			}
			if e == nil && digest(b) != prev {
				got := mono()
				x, e := parse(b)
				if e != nil {
					return e
				}
				if e = g.apply(&chainState, x, got); e != nil {
					return e
				}
				prev = digest(b)
			}
		}
		if srv == nil && (!active || allowed.Load()) {
			var e error
			srv, e = server()
			if e != nil {
				return e
			}
			defer srv.Close()
			log("ready", data{"guard": active})
			series(role+"_health", "127.0.0.1", "127.0.0.1", pod, base+10e6, &workers)
		}
		if sample <= 160 && mono() >= base+int64(sample)*500000000 {
			if srv == nil {
				return bad
			}
			if active {
				snap, e := g.snapshot()
				if e != nil || g.attached() != nil {
					return bad
				}
				log("sample", data{"seq": sample, "counts": snap, "linked": true, "generation": generation.Load(), "boot_ns": nano(unix.CLOCK_BOOTTIME)})
			} else {
				log("unfiltered", data{"seq": sample, "no_local_actuator": true})
			}
			sample++
		}
		time.Sleep(8 * time.Millisecond)
	}
	workers.Wait()
	if sample != 161 || srv == nil {
		return bad
	}
	log("sealed", data{"samples": sample})
	// Keep any BPF links and the target alive until the verified owner retires this specific Pod.
	if role == "target" {
		time.Sleep(10 * time.Minute)
	}
	return nil
}
func runCase() error {
	start, e := strconv.ParseInt(env("START_UTC_NS"), 10, 64)
	base := mono() + start - time.Now().UnixNano()
	if e != nil || base-mono() <= int64(time.Second) || base-mono() > 300e9 || env("CAMPAIGN") == "" || env("NODE_NAME") == "" || arms[run] == "" {
		return bad
	}
	log("schedule", data{"start_ns": start, "base_mono_ns": base, "arm": arms[run]})
	switch role {
	case "target":
		if ns != "trg31-hc-a" {
			return bad
		}
		return serve(base, arms[run] == "TRG32")
	case "witness":
		if ns != "trg31-hc-u" {
			return bad
		}
		return serve(base, false)
	case "timer":
		if ns != "trg31-hc-u" {
			return bad
		}
		return clockRun(base)
	case "client":
		if ns != "trg31-hc-u" || os.Geteuid() == 0 {
			return bad
		}
		var wg sync.WaitGroup
		for _, kind := range []string{"target", "witness"} {
			key := strings.ToUpper(kind)
			series(kind, localIP("POD_IP"), localIP(key+"_IP"), env(key+"_UID"), base+10e6, &wg)
		}
		wg.Wait()
		return nil
	}
	return bad
}
func main() {
	if env("ROLE") == "relay" {
		if arms[env("RUN")] != "TRG32" {
			os.Exit(3)
		}
		if len(os.Args) == 2 && os.Args[1] == "publish" {
			if relay() != nil {
				os.Exit(3)
			}
			return
		}
		if len(os.Args) != 1 {
			os.Exit(3)
		}
		time.Sleep(950 * time.Second)
		return
	}
	e := setup()
	if e == nil {
		e = runCase()
	}
	if e != nil {
		log("error", data{"cause": e.Error()})
		if role == "target" {
			time.Sleep(10 * time.Minute)
		}
		os.Exit(3)
	}
	log("stop", data{"complete": true})
}
