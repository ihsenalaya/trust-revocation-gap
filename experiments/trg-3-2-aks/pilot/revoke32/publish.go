//go:build linux

// Isolated two-decision authority. Both keys are ephemeral test keys. No
// credentials or challenges leave this process through its event stream.
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"trg31/agent/internal/fence32"
)

func requireJournal32(ok bool) {
	if !ok {
		panic("lab decision rejected")
	}
}
func hexLab32(s string) bool {
	b, e := hex.DecodeString(s)
	return e == nil && len(b) == 32 && hex.EncodeToString(b) == s
}
func wireLab32(v any) string {
	raw, e := json.Marshal(v)
	must(e)
	return string(raw)
}

func expectedBinding() fence32.Binding {
	requireJournal32(hexLab32(env("CID")) && hexLab32(env("PLAN_SHA")) &&
		uid.MatchString(env("POD_UID")) && uid.MatchString(env("ASSESS_UID")) &&
		env("POD_UID") != env("ASSESS_UID") && nameOK(env("NODE")) && uid.MatchString(env("BOOT")))
	spec := []string{env("RUN"), env("POD_UID"), env("CID"), env("NODE"), env("BOOT"), env("PLAN_SHA")}
	return fence32.Binding{Backend: "C", AssessmentUID: env("ASSESS_UID"), WorkloadUID: env("POD_UID"),
		Image: env("IMAGE"), SpecHash: fence32.SHA(wireLab32(spec))}
}

func labConfig(pub, source string) fence32.Config {
	c := fence32.Config{
		ClusterUID: env("CLUSTER_UID"), NamespaceUID: env("NS_UID"), Namespace: "trg31-controls",
		Workload: env("RUN"), Image: env("IMAGE"), Backend: "C",
		JournalNamespace: "trg31-system", JournalName: env("RUN"), JournalUID: env("JOURNAL_UID"),
		PublicKeyB64: pub, SourceKeyB64: source,
	}
	requireJournal32(uid.MatchString(c.ClusterUID) && uid.MatchString(c.NamespaceUID) &&
		uid.MatchString(c.JournalUID) && nameOK(c.JournalName) && len(c.JournalName) <= 63)
	return c
}

func journalRouteLab32(c fence32.Config) string {
	requireJournal32(c.JournalNamespace == "trg31-system" && c.JournalName == env("RUN") &&
		nameOK(c.JournalName) && c.JournalUID == env("JOURNAL_UID"))
	return "/api/v1/namespaces/trg31-system/configmaps/" + c.JournalName
}

type objectLab32 struct {
	APIVersion, Kind string
	Metadata         json.RawMessage
	Data, BinaryData map[string]string
	Immutable        bool
}

func (obj objectLab32) verified(c fence32.Config) cm {
	var m metadata
	must(json.Unmarshal(obj.Metadata, &m))
	requireJournal32(obj.APIVersion == "v1" && obj.Kind == "ConfigMap" && !obj.Immutable &&
		len(obj.BinaryData) == 0 && valid(m, c.JournalNamespace, c.JournalName) && m.UID == c.JournalUID &&
		m.Labels["trg32.io/revoke"] == c.JournalName && len(m.OwnerReferences) == 0)
	return cm{Metadata: m, Data: obj.Data}
}

func getLab32(a *api, c fence32.Config) objectLab32 {
	var obj objectLab32
	_, _, err := a.get(context.Background(), journalRouteLab32(c), &obj)
	must(err)
	obj.verified(c)
	return obj
}

func readJournal(a *api, cfg fence32.Config) cm {
	return getLab32(a, cfg).verified(cfg)
}

// Carry server metadata, including the original UID and opaque resourceVersion.
// A stale CAS or ambiguous response terminates this attempt. Never create or
// replace any other object, and never retry with an unverified new version.
func putLab32(a *api, c fence32.Config, old objectLab32, data map[string]string) (objectLab32, uint64, uint64) {
	prev := old.verified(c)
	body := wireLab32(map[string]any{"apiVersion": "v1", "kind": "ConfigMap", "metadata": old.Metadata, "data": data})
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPut,
		"https://kubernetes.default.svc"+journalRouteLab32(c), bytes.NewBufferString(body))
	must(err)
	token, err := os.ReadFile(sa + "token")
	must(err)
	requireJournal32(len(token) > 0)
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(token)))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	begin := mono()
	resp, err := a.client.Do(req)
	must(err)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		trace("put_error", map[string]any{"status": resp.StatusCode, "put_begin_ns": begin})
		panic("journal CAS was not confirmed")
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	ack := mono()
	must(err)
	requireJournal32(len(raw) <= limit)
	var obj objectLab32
	must(json.Unmarshal(raw, &obj))
	after := obj.verified(c)
	requireJournal32(after.Metadata.ResourceVersion != prev.Metadata.ResourceVersion && maps.Equal(after.Data, data))
	return obj, begin, ack
}

func awaitLab32(l *net.TCPListener) net.Conn {
	plan := env("PLAN_SHA")
	must(l.SetDeadline(time.Now().Add(110 * time.Second)))
	for {
		c, e := l.Accept()
		must(e)
		must(c.SetReadDeadline(time.Now().Add(2 * time.Second)))
		line, err := bufio.NewReaderSize(c, 128).ReadSlice('\n')
		if err == nil && len(line) == 65 && hexLab32(string(line[:64])) &&
			subtle.ConstantTimeCompare([]byte(fence32.SHA(string(line[:64]))), []byte(plan)) == 1 {
			return c
		}
		c.Close()
	}
}

func authority() {
	requireJournal32(env("ROLE") == "controller")
	boot, e := os.ReadFile("/proc/sys/kernel/random/boot_id")
	must(e)
	requireJournal32(strings.TrimSpace(string(boot)) == env("BOOT"))
	pub, key, e := ed25519.GenerateKey(rand.Reader)
	must(e)
	defer clear(key)
	src, sign, e := ed25519.GenerateKey(rand.Reader)
	must(e)
	defer clear(sign)
	enc := base64.StdEncoding.EncodeToString
	cfg := labConfig(enc(pub), enc(src))
	bind := expectedBinding()
	a, e := newAPI(config{Namespace: cfg.Namespace})
	must(e)
	defer a.client.CloseIdleConnections()
	current := getLab32(a, cfg)
	requireJournal32(len(current.Data) == 0)
	l, e := net.ListenTCP("tcp4", &net.TCPAddr{Port: 18183})
	must(e)
	defer l.Close()
	trace("keys", map[string]any{"public": cfg.PublicKeyB64, "source": cfg.SourceKeyB64})
	conn := awaitLab32(l)
	defer conn.Close()
	l.Close()
	publish := func(g uint64, state, action string) {
		issued := time.Now().UTC()
		stimulus := wireLab32([]any{"TRG32/lab/v1", cfg.ScopeHash(), bind.SpecHash, g, state, issued})
		sig := ed25519.Sign(sign, []byte(stimulus))
		requireJournal32(ed25519.Verify(src, []byte(stimulus), sig))
		rec := fence32.Record{Binding: bind, Generation: g, Version: int64(g), State: state, Action: action,
			Issued: issued, Expires: issued.Add(11900 * time.Millisecond), Digest: fence32.SHA(stimulus),
			KeyPin: fence32.SHA(wireLab32(cfg.SourceKeyB64))}
		t0 := mono()
		rec.Decided = time.Now().UTC()
		hi := mono()
		sealed, err := cfg.Seal(wireLab32(rec), key, time.Now())
		must(err)
		next, begin, ack := putLab32(a, cfg, current, sealed)
		verified, err := cfg.Open(cfg.JournalUID, next.Data, time.Now())
		must(err)
		requireJournal32(verified.Generation == g && verified.State == state && verified.Binding == bind)
		current = next
		trace("decision", map[string]any{"g": g, "t0_ns": t0, "t0_hi_ns": hi, "put_begin_ns": begin,
			"put_ack_ns": ack, "record": sealed["record"], "signature": sealed["signature"],
			"scope_sha256": cfg.ScopeHash(), "rv": current.verified(cfg).Metadata.ResourceVersion,
			"stimulus": stimulus, "source_signature": enc(sig)})
	}
	publish(1, "TRUSTED", "")
	target := time.Now().Truncate(time.Second).Add(6 * time.Second)
	scheduled := mono() + uint64(time.Until(target))
	at := scheduled - 3125000000
	trace("plan", map[string]any{"at": at, "scheduled_ns": scheduled})
	must(conn.SetWriteDeadline(time.Now().Add(time.Second)))
	_, e = fmt.Fprintf(conn, "%d\n", at)
	must(e)
	time.Sleep(time.Duration(int64(scheduled) - int64(mono())))
	publish(2, "REVOKED", "quarantine")
}
