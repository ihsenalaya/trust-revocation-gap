//go:build linux

package main

import (
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestHint32Source(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "latest")
	publish := func(hash string) {
		path := filepath.Join(dir, "incoming")
		if os.WriteFile(path, []byte(`{"payload_sha256":"`+hash+`"}`), 0600) != nil || os.Rename(path, file) != nil {
			t.Fatal("publish")
		}
	}
	before, after := strings.Repeat("a", 64), strings.Repeat("b", 64)
	publish(before)
	armed := make(chan struct{}, 1)
	done := make(chan int, 1)
	go func() {
		w := httptest.NewRecorder()
		waitSource32(w, dir, before, func() ([]byte, error) {
			b, e := os.ReadFile(file)
			select {
			case armed <- struct{}{}:
			default:
			}
			return b, e
		})
		done <- w.Code
	}()
	select {
	case <-armed:
	case <-time.After(2 * time.Second):
		t.Fatal("no subscription")
	}
	publish(after)
	select {
	case code := <-done:
		if code != 204 {
			t.Fatal(code)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("no wake")
	}
	w := httptest.NewRecorder()
	waitSource32(w, dir, before, func() ([]byte, error) { return os.ReadFile(file) })
	if w.Code != 204 || w.Body.Len() != 0 {
		t.Fatal("missed prior publication or returned payload")
	}
}
