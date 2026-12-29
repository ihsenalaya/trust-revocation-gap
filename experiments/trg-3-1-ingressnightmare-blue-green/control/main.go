// SPDX-License-Identifier: Apache-2.0
package main

import (
	"context"
	"crypto/tls"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"syscall"
	"time"

	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/client"

	v "github.com/ihsenalaya/trust-revocation-gap/operator/api/v1alpha1"
)

const imageA = "registry.k8s.io/ingress-nginx/controller@sha256:14b086caae811a1cb3cae9b6c316042c157c6bbde046f1fc7a5297012a2c92bb"
const imageB = "registry.k8s.io/ingress-nginx/controller@sha256:5c2a1b6c03c4d18ecf14685d21a32bf6763a022f6f8cc07e9578f6cd5eca6180"

func initGate() error {
	uid := os.Getenv("POD_UID")
	if !regexp.MustCompile("^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$").MatchString(uid) {
		return reject
	}
	start := time.Now()
	name := filepath.Join(gateDir, uid)
	for time.Since(start) < 60*time.Second {
		st, e := os.Lstat(name)
		if e == nil && st.Mode().IsRegular() && st.Mode().Perm() == 0444 && st.Size() == int64(len(uid)+1) && st.ModTime().After(start) {
			owner, ok := st.Sys().(*syscall.Stat_t)
			if ok && owner.Uid == 0 && owner.Nlink == 1 {
				b, e := os.ReadFile(name)
				if e == nil && string(b) == uid+"\n" {
					return nil
				}
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	return reject
}
func direct(cfg *rest.Config) (client.Client, error) {
	s := runtime.NewScheme()
	if scheme.AddToScheme(s) != nil || v.AddToScheme(s) != nil {
		return nil, reject
	}
	cfg.QPS = 70
	cfg.Burst = 90
	cfg.Timeout = 2 * time.Second
	return client.New(cfg, client.Options{Scheme: s})
}
func delay(previous time.Duration, err error) time.Duration {
	if err == nil {
		return 250 * time.Millisecond
	}
	return min(2*time.Second, previous*2)
}
func (c *control) poll(ctx context.Context, side string) {
	interval := 250 * time.Millisecond
	for ctx.Err() == nil {
		sub, cancel := context.WithTimeout(ctx, 3500*time.Millisecond)
		err := c.step(sub, side)
		cancel()
		interval = delay(interval, err)
		if err != nil {
			log.Printf("reconcile side=%s retry=%s error=%T", side, interval, err)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(interval):
		}
	}
}
func execute(args []string) error {
	if len(args) == 4 && args[0] == "issue" {
		return issueCLI(args[1], args[2], args[3])
	}
	if len(args) != 1 {
		return reject
	}
	if args[0] == "gate" {
		return initGate()
	}
	if args[0] != "controller" && args[0] != "webhook" {
		return reject
	}
	env := os.Getenv
	pub, e := b64.DecodeString(env("TRG_BG_PUBLIC_KEY"))
	c := &control{key: pub, run: env("TRG_BG_RUN"), backend: env("TRG_BG_BACKEND"), a: env("TRG_BG_BLUE"), b: env("TRG_BG_GREEN"), bench: env("TRG31_BENCH_IMAGE"), gate: env("TRG31_GATE_IMAGE"), clock: time.Now}
	if e != nil || !c.valid() || c.a != imageA || c.b != imageB || env("TRG_BG_NAMESPACE") != namespace {
		return reject
	}
	cfg, e := rest.InClusterConfig()
	if e != nil {
		return reject
	}
	c.Client, e = direct(cfg)
	if e != nil {
		return reject
	}
	if args[0] == "webhook" {
		srv := http.Server{Addr: ":8443", Handler: c, TLSConfig: &tls.Config{MinVersion: tls.VersionTLS13}, ReadHeaderTimeout: 2 * time.Second, ReadTimeout: 4 * time.Second, WriteTimeout: 4 * time.Second}
		return srv.ListenAndServeTLS("/tls/tls.crt", "/tls/tls.key")
	}
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer cancel()
	go c.poll(ctx, blue)
	c.poll(ctx, green)
	return nil
}
func main() {
	if err := execute(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "TRG BG: operation not accepted")
		os.Exit(1)
	}
}
