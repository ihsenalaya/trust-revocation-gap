//go:build linux

package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

// There is no authorization channel here. The main goroutine performs the
// complete, original renewal2 cycle. An unavailable or stale watch never
// postpones periodic reconciliation, lease expiry or a durable refusal.
func (a *api) notify32(ctx context.Context, wake chan<- uint64) {
	for ctx.Err() == nil {
		a.listen32(ctx, wake)
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Second):
		}
	}
}
func (a *api) listen32(ctx context.Context, wake chan<- uint64) {
	// Point selection by exact name. No list, no write, no new journal access.
	const key = "trg31-decision"
	route := a.base() + "configmaps?watch=1&fieldSelector=metadata.name%3D" + key + "&timeoutSeconds=60"
	req, e := http.NewRequestWithContext(ctx, "GET", "https://kubernetes.default.svc"+route, nil)
	if e != nil {
		return
	}
	token, e := os.ReadFile(sa + "token")
	if e != nil || len(token) == 0 {
		return
	}
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(token)))
	req.Header.Set("Accept", "application/json")
	// Keep the original TLS roots, transport and redirect policy. The timeout
	// below applies only to the watch, never to any decision GET.
	hc := *a.client
	hc.Timeout = 65 * time.Second
	r, e := hc.Do(req)
	if e != nil {
		return
	}
	defer r.Body.Close()
	if r.StatusCode != http.StatusOK {
		return
	}
	decodeHints32(io.LimitReader(r.Body, limit), a.cfg.Namespace, wake, mono)
}

func decodeHints32(in io.Reader, ns string, wake chan<- uint64, clock func() uint64) {
	dec := json.NewDecoder(in)
	for {
		var evt struct {
			Type   string
			Object cm
		}
		if dec.Decode(&evt) != nil || evt.Type == "ERROR" {
			return
		}
		v := evt.Object
		if evt.Type != "MODIFIED" && evt.Type != "ADDED" && evt.Type != "DELETED" {
			continue
		}
		if v.Metadata.Name != "trg31-decision" || v.Metadata.Namespace != ns {
			continue
		}
		// A TRUSTED pending edge would race the ATA update. Do not start a
		// speculative grant cycle from it. Its regular verification still runs.
		if evt.Type != "DELETED" && v.Data["state"] == "TRUSTED" && v.Data["operational"] == "pending" {
			continue
		}
		select {
		case wake <- clock():
		default:
		}
	}
}
