//go:build linux

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// An in-memory API server. Writes follow the controller order exactly:
// anchor, decision pending, decision applied, assessment status.
type fakeAPI struct {
	mu             sync.Mutex
	c              config
	b              binding
	rv             int
	gen            uint64
	ata            assessment
	dec, anc       cm
	reads          int
	beforeRead     func(n int, path string)
	anchorRevoked  bool
	revokedAtReads int
}

const decisionUID, anchorUID = "00000000-0000-4000-8000-000000000005", "00000000-0000-4000-8000-000000000006"

func (f *fakeAPI) meta(uid, name string) metadata {
	f.rv++
	return metadata{Name: name, Namespace: f.c.Namespace, ResourceVersion: string(rune('a'+f.rv%26)) + time.Duration(f.rv).String(), UID: uid,
		Labels: map[string]string{selector: f.c.Workload, "trg31.io/assessment": f.b.Assessment, "trg31.io/workload": f.b.Workload, "trg31.io/manager": "controller31"}}
}
func (f *fakeAPI) stamps(g uint64) (string, string) {
	t := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC).Add(time.Duration(g) * time.Second)
	return t.Format(time.RFC3339Nano), t.Add(12 * time.Second).Format(time.RFC3339Nano)
}
func (f *fakeAPI) writeAnchor(g uint64, state string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	from, to := f.stamps(g)
	r := map[string]any{"State": state, "Isolation": "open", "Version": g, "Generation": g, "Issued": from, "Decided": from, "Expires": to,
		"Binding": map[string]string{"WorkloadUID": f.b.Workload, "AssessmentUID": f.b.Assessment, "Backend": f.c.Mode, "Image": f.c.Image}}
	if state == "REVOKED" {
		r["Isolation"], r["Withdrawn"], r["DrainUntil"] = "drain", from, to
		f.anchorRevoked = true
	}
	buf, _ := json.Marshal(r)
	f.anc = cm{f.meta(anchorUID, "trg31-anchor-blue"), map[string]string{"record": string(buf)}}
}
func (f *fakeAPI) writeDecision(g uint64, op string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	from, to := f.stamps(g)
	f.dec = cm{f.meta(decisionUID, "trg31-decision-blue"), map[string]string{"assessmentUID": f.b.Assessment, "workloadUID": f.b.Workload, "image": f.c.Image,
		"backend": f.c.Mode, "withdrawnAt": "", "drainUntil": "", "isolation": "open", "state": "TRUSTED", "generation": uintText(g), "operational": op,
		"decidedAt": from, "expiresAt": to}}
}
func (f *fakeAPI) writeStatus(g uint64) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.ata.Status.ObservedGeneration = 1
	f.ata.Status.TrustState = "TRUSTED"
	f.ata.Status.Conditions = []condition{{"TRG31Applied", "True", "generation=" + uintText(g) + " operational=applied", 1}}
}
func uintText(g uint64) string { b, _ := json.Marshal(g); return string(b) }

func (f *fakeAPI) RoundTrip(r *http.Request) (*http.Response, error) {
	if f.beforeRead != nil {
		f.mu.Lock()
		n := f.reads
		f.mu.Unlock()
		f.beforeRead(n, r.URL.Path)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reads++
	var out any
	switch {
	case strings.Contains(r.URL.Path, "artifacttrustassessments"):
		out = f.ata
	case strings.HasSuffix(r.URL.Path, "trg31-decision-blue"):
		out = f.dec
	case strings.HasSuffix(r.URL.Path, "trg31-anchor-blue"):
		out = f.anc
	}
	buf, e := json.Marshal(out)
	return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(buf)), Header: http.Header{}, Request: r}, e
}

func newFake(t *testing.T) (*fakeAPI, *api) {
	t.Helper()
	dir := t.TempDir() + "/"
	if os.WriteFile(filepath.Join(dir, "token"), []byte("fixture"), 0600) != nil {
		t.Fatal("token")
	}
	old := sa
	sa = dir
	t.Cleanup(func() { sa = old })
	c, b, _, _ := fixture()
	f := &fakeAPI{c: c, b: b}
	f.ata.Metadata = metadata{Name: c.Assessment, Namespace: c.Namespace, UID: b.Assessment, ResourceVersion: "1", Generation: 1}
	f.ata.Spec.ArtifactRef = c.Image
	f.ata.Spec.Workload.Kind, f.ata.Spec.Workload.Name, f.ata.Spec.Workload.Namespace = "Deployment", c.Workload, c.Namespace
	f.writeAnchor(4, "TRUSTED")
	f.writeDecision(4, "applied")
	f.writeStatus(4)
	return f, &api{cfg: c, client: &http.Client{Transport: f}}
}
func (f *fakeAPI) renew(g uint64, gap time.Duration) {
	f.writeAnchor(g, "TRUSTED")
	time.Sleep(gap)
	f.writeDecision(g, "pending")
	time.Sleep(gap)
	f.writeDecision(g, "applied")
	time.Sleep(gap)
	f.writeStatus(g)
}
func quiet(update) error { return nil }

// The defect: an ordinary renewal seen half-written must not deny Blue.
func TestRenewalRace(t *testing.T) {
	f, a := newFake(t)
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		for g := uint64(5); ; g++ {
			select {
			case <-stop:
				return
			case <-time.After(60 * time.Millisecond):
				f.renew(g, 8*time.Millisecond)
			}
		}
	}()
	denied, n := 0, 0
	for end := time.Now().Add(4 * time.Second); time.Now().Before(end); n++ {
		_, r, e := a.decision(context.Background(), quiet)
		if e != nil {
			denied++
		} else if r.Data["state"] != "TRUSTED" || r.Anchor != anchorUID || r.UID != decisionUID {
			t.Fatal("inconsistent answer")
		}
		time.Sleep(time.Millisecond)
	}
	close(stop)
	<-done
	t.Logf("reads=%d denied=%d", n, denied)
	if denied != 0 || n < 50 {
		t.Fatalf("trusted workload denied %d times out of %d", denied, n)
	}
}
