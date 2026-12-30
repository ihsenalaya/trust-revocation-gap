// SPDX-License-Identifier: Apache-2.0
// Signed source for the isolated A-t0 pilot. The locked historical statement,
// signed and sign definitions are appended verbatim by driver.Dockerfile.
package main

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"
	core "k8s.io/api/core/v1"
	m "k8s.io/apimachinery/pkg/apis/meta/v1"
	api "k8s.io/client-go/kubernetes/typed/core/v1"
	"k8s.io/client-go/rest"
)

const (
	namespace = "trg31-ap201"
	workload  = "ap-target"
	image     = "mcr.microsoft.com/azurelinux/base/python@sha256:8c6133f05d3247d5a6ae893737dc5a442c56c8315d5e6bdc2a05882696ef7545"
	config    = "trustgap-controlled-evidence"
	directory = "/evidence/ap201"
)

var digest = regexp.MustCompile("^.+@sha256:[a-f0-9]{64}$")

func check(ok bool, code string) {
	if !ok {
		log.Fatal(code) // Static codes only. No Kubernetes errors or credential material.
	}
}

func hash(value string) string { return fmt.Sprintf("%x", sha256.Sum256([]byte(value))) }

func stamp() [3]int64 {
	var lo, hi unix.Timespec
	check(unix.ClockGettime(unix.CLOCK_MONOTONIC, &lo) == nil, "source_clock")
	wall := time.Now().UTC().UnixNano()
	check(unix.ClockGettime(unix.CLOCK_MONOTONIC, &hi) == nil && lo.Nano() <= hi.Nano(), "source_clock")
	return [3]int64{lo.Nano(), wall, hi.Nano()}
}

type publisher struct {
	addr string
	current atomic.Pointer[[]byte]
}

func (p *publisher) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil || host != "127.0.0.1" || r.Host != p.addr || r.Method != "GET" ||
		r.RequestURI != "/evidence/"+url.PathEscape(image) || r.ContentLength != 0 {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	snapshot := p.current.Load()
	if snapshot == nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(*snapshot)
}

// One namespace, one pre-provisioned ConfigMap, one conditional PUT. Never
// create a replacement object or silently adopt a prior run's public key.
type binding struct {
	cm api.ConfigMapInterface
	uid, rv, base, key string
}

func (b *binding) read(ctx context.Context) *core.ConfigMap {
	obj, err := b.cm.Get(ctx, config, m.GetOptions{})
	check(err == nil && obj.Name == config && obj.Namespace == namespace && obj.UID != "" &&
		obj.ResourceVersion != "" && obj.DeletionTimestamp == nil && len(obj.OwnerReferences) == 0 &&
		len(obj.BinaryData) == 0 && obj.Data["phase"] == "ap201", "source_config")
	return obj
}

func (b *binding) verify() {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	obj := b.read(ctx)
	check(string(obj.UID) == b.uid && obj.ResourceVersion == b.rv && len(obj.Data) == 3 &&
		obj.Data["baseURL"] == b.base && obj.Data["trustedPublicKeyB64"] == b.key, "source_drift")
}

func bind(addr, key string) *binding {
	cfg, err := rest.InClusterConfig()
	check(err == nil && !cfg.Insecure, "source_client")
	cfg.Timeout = 4*time.Second
	cfg.Proxy = func(*http.Request) (*url.URL, error) { return nil, nil }
	hc, err := rest.HTTPClientFor(cfg)
	check(err == nil, "source_transport")
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	client, err := api.NewForConfigAndClient(cfg, hc)
	check(err == nil, "source_client")
	b := &binding{cm: client.ConfigMaps(namespace), base: "http://"+addr, key: key}
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	obj := b.read(ctx)
	check(len(obj.Data) == 1 && (obj.Immutable == nil || !*obj.Immutable), "source_not_fresh")
	old := obj.ResourceVersion
	b.uid = string(obj.UID)
	obj.Data["baseURL"], obj.Data["trustedPublicKeyB64"] = b.base, key
	saved, err := b.cm.Update(ctx, obj, m.UpdateOptions{})
	check(err == nil && string(saved.UID) == b.uid && saved.ResourceVersion != "" &&
		saved.ResourceVersion != old, "source_config_put")
	b.rv = saved.ResourceVersion
	return b
}

// Keep each public signed envelope independently. The serving snapshot
// changes atomically only after the data and directory entry are durable.
func persist(n int, raw []byte) {
	f, err := os.OpenFile(fmt.Sprintf("source-%02d.json", n), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	check(err == nil, "source_archive")
	count, err := f.Write(raw)
	check(err == nil && count == len(raw) && f.Sync() == nil && f.Close() == nil, "source_sync")
	d, err := os.Open(".")
	check(err == nil && d.Sync() == nil && d.Close() == nil, "source_directory")
}

func main() {
	log.SetFlags(0)
	cwd, err := os.Getwd()
	check(err == nil && cwd == directory && os.Getenv("TRG31_BACKEND") == "A" &&
		os.Getenv("TRG31_NAMESPACE") == namespace && os.Getenv("TRG31_WORKLOAD") == workload &&
		os.Getenv("TRG31_ASSESSMENT") == workload && os.Getenv("TRG31_IMAGE") == image, "source_scope")
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	check(err == nil, "source_key")
	key := base64.StdEncoding.EncodeToString(pub)
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	check(err == nil, "source_listener")
	host, _, err := net.SplitHostPort(listener.Addr().String())
	check(err == nil && host == "127.0.0.1", "source_loopback")
	p := &publisher{addr: listener.Addr().String()}
	srv := &http.Server{Handler: p, ReadHeaderTimeout: time.Second, ReadTimeout: 2*time.Second,
		WriteTimeout: 2*time.Second, IdleTimeout: 15*time.Second, MaxHeaderBytes: 8192,
		ErrorLog: log.New(io.Discard, "", 0)}
	stopped := make(chan error, 1)
	go func() { stopped <- srv.Serve(listener) }()
	in := bufio.NewScanner(os.Stdin)
	in.Buffer(make([]byte, 64), 64)
	out := json.NewEncoder(os.Stdout)
	var previous int64
	var b *binding
	for i, command := range []string{"trusted", "revoked", "trusted"} {
		check(in.Scan() && in.Text() == command, "source_command")
		if i == 0 {
			b = bind(p.addr, key)
		}
		b.verify()
		value, err := sign(priv.Seed(), image, command, time.Now(), previous)
		check(err == nil, "source_sign")
		raw, err := json.Marshal(value)
		check(err == nil, "source_json")
		persist(i+1, raw)
		select {
		case <-stopped:
			log.Fatal("source_http_stopped")
		default:
		}
		before := stamp()
		p.current.Store(&raw)
		published := time.Now().UTC()
		after := stamp()
		check(before[2] <= after[0] && before[1] <= published.UnixNano() &&
			published.UnixNano() <= after[1], "source_clock")
		check(out.Encode(map[string]any{
			"statement": value, "key": key, "published": published, "before": before, "after": after,
			"config_uid_sha256": hash(b.uid), "config_rv_sha256": hash(b.rv),
		}) == nil, "source_ack")
		previous = value.Statement.Version
	}
	// The A collector dates its observations at successful retrieval. There
	// is no implicit self-renewal, fourth command, or exit at EOF.
	clear(priv)
	<-stopped
	log.Fatal("source_http_stopped")
}
