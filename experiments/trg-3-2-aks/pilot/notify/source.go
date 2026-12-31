//go:build linux

package main

import (
	"encoding/json"
	"net/http"
	"os"
	"syscall"
	"time"
)

// Only a wake-up hint. Never return proof or grant via this path.
// Arm inotify before reading latest, so a publication before or during
// subscription is caught by either the comparison or the queued rename.
var waitSlot32 = make(chan struct{}, 2)

func waitSource32(w http.ResponseWriter, path string, after string, read func() ([]byte, error)) {
	w.Header().Set("Cache-Control", "no-store")
	if len(after) != 64 {
		w.WriteHeader(400)
		return
	}
	select {
	case waitSlot32 <- struct{}{}:
		defer func() { <-waitSlot32 }()
	default:
		w.WriteHeader(429)
		return
	}
	fd, e := syscall.InotifyInit1(syscall.IN_CLOEXEC | syscall.IN_NONBLOCK)
	if e != nil {
		w.WriteHeader(503)
		return
	}
	f := os.NewFile(uintptr(fd), "source-watch")
	defer f.Close()
	if _, e = syscall.InotifyAddWatch(fd, path, syscall.IN_MOVED_TO); e != nil {
		w.WriteHeader(503)
		return
	}
	if f.SetReadDeadline(time.Now().Add(800*time.Millisecond)) != nil {
		w.WriteHeader(503)
		return
	}
	var buf [4096]byte
	for {
		raw, e := read()
		var v signed
		if e != nil || json.Unmarshal(raw, &v) != nil || len(v.Hash) != 64 {
			w.WriteHeader(503)
			return
		}
		if v.Hash != after {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if _, e = f.Read(buf[:]); e != nil {
			w.WriteHeader(http.StatusNotModified)
			return
		}
	}
}
