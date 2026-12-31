//go:build linux

package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"trg31/agent/internal/fence32"
)

// The watch can only wake the original single writer. A notification never
// grants rights, advances a durable generation or substitutes for a GET.
func (a *api) watchWithdrawals(ctx context.Context, cfg fence32.Config, wake chan<- uint64) {
	if !dns.MatchString(cfg.JournalNamespace) || !nameOK(cfg.JournalName) || !uid.MatchString(cfg.JournalUID) {
		return
	}
	var observed uint64
	for ctx.Err() == nil {
		if !a.watchJournal32(ctx, cfg, wake, &observed) {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Second):
		}
	}
}

// A reconnect requests current state, including an initial ADDED. No opaque
// resource version is interpreted numerically. A gap falls back to native polling.
func (a *api) watchJournal32(ctx context.Context, cfg fence32.Config, wake chan<- uint64, observed *uint64) bool {
	route := "https://kubernetes.default.svc/api/v1/namespaces/" + cfg.JournalNamespace +
		"/configmaps?watch=true&resourceVersion=0&timeoutSeconds=60&fieldSelector=" +
		url.QueryEscape("metadata.name="+cfg.JournalName)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, route, nil)
	if err != nil {
		return false
	}
	token, err := os.ReadFile(sa + "token")
	if err != nil || len(token) == 0 {
		return true
	}
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(token)))
	req.Header.Set("Accept", "application/json")
	client := *a.client // Keep the pinned CA, transport and redirect veto.
	client.Timeout = 65 * time.Second
	r, err := client.Do(req)
	if err != nil {
		return true
	}
	defer r.Body.Close()
	if r.StatusCode != http.StatusOK {
		return r.StatusCode != http.StatusForbidden
	}
	readWithdrawals32(ctx, io.LimitReader(r.Body, limit), cfg, wake, observed)
	return true
}

func readWithdrawals32(ctx context.Context, in io.Reader, cfg fence32.Config, wake chan<- uint64, observed *uint64) {
	dec := json.NewDecoder(in)
	for ctx.Err() == nil {
		var event struct {
			Type   string
			Object struct {
				Metadata   metadata
				Data       map[string]string
				BinaryData map[string]string
			}
		}
		if dec.Decode(&event) != nil || event.Type == "ERROR" {
			return
		}
		x := event.Object
		if (event.Type != "ADDED" && event.Type != "MODIFIED") ||
			!valid(x.Metadata, cfg.JournalNamespace, cfg.JournalName) ||
			x.Metadata.UID != cfg.JournalUID || len(x.Metadata.OwnerReferences) != 0 || len(x.BinaryData) != 0 {
			continue
		}
		// Record only a deduplication hint scoped to this watcher. Durable
		// anti-replay and every identity check remain in service.cycle.
		rec, err := cfg.Open(x.Metadata.UID, x.Data, time.Now())
		if err != nil || rec.Generation <= *observed {
			continue
		}
		*observed = rec.Generation
		if rec.State != "REVOKED" || ctx.Err() != nil {
			continue
		}
		select {
		case wake <- mono():
		default: // A pending cycle will fetch the current journal.
		}
	}
}
