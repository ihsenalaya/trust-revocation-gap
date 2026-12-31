package controller

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestHint32(t *testing.T) {
	for _, code := range []int{204, 304, 503, 200} {
		h := strings.Repeat("a", 64)
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("X-Trg32-After") != h || r.URL.Path != "/evidence/test" || r.Method != "GET" {
				t.Error("watch scope")
			}
			w.WriteHeader(code)
		}))
		start := time.Now()
		d := 80 * time.Millisecond
		evidenceHint32{server.URL, h}.wait(context.Background(), d, server.Client(), "test")
		elapsed := time.Since(start)
		server.Close()
		if code != 204 && elapsed < d {
			t.Fatal("failed watch bypassed periodic interval")
		}
		if code == 204 && elapsed >= d {
			t.Fatal("missed hint")
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	evidenceHint32{}.wait(ctx, time.Hour, nil, "test")
}
