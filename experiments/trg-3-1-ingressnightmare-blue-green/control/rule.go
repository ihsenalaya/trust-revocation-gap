// SPDX-License-Identifier: Apache-2.0
// Controlled advisory replay. The private key never enters the reconciler.
package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
	"time"

	core "k8s.io/api/core/v1"
	m "k8s.io/apimachinery/pkg/apis/meta/v1"
)

const namespace = "trg31-bg"
const label = "trg31.io/target"
const authority = "trg31-rule"
const blue = "blue"
const green = "green"
const ttl = 12 * time.Second
const drainMax = 14 * time.Second
const advisory = "CVE-2025-1974"
const component = "ingress-nginx/controller"
const format = "trg31-bg-advisory/v1"

var b64 = base64.StdEncoding.Strict()
var digestRE = regexp.MustCompile("^[a-z0-9][a-z0-9._:/-]*@sha256:[0-9a-f]{64}$")
var token = regexp.MustCompile("^[a-zA-Z0-9][a-zA-Z0-9._-]{0,126}$")
var hashRE = regexp.MustCompile("^[0-9a-f]{64}$")
var reject = errors.New("binding or proof rejected")

func hash(x any) string        { b, _ := json.Marshal(x); return fmt.Sprintf("%x", sha256.Sum256(b)) }
func stamp(t time.Time) string { return t.UTC().Format(time.RFC3339Nano) }
func strict(raw []byte, v any) error {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(v) != nil || d.Decode(&struct{}{}) != io.EOF {
		return reject
	}
	return nil
}

type identity struct {
	Image      string `json:"image"`
	Deployment string `json:"deploymentUID"`
	Assessment string `json:"assessmentUID"`
	Service    string `json:"serviceUID"`
}
type scope struct {
	Run          string   `json:"run"`
	Namespace    string   `json:"namespace"`
	Blue         identity `json:"blue"`
	Green        identity `json:"green"`
	Attestation  string   `json:"attestationSHA256"`
	DrainAllowed bool     `json:"drainAllowed"`
}

func (s scope) subject(side string) identity {
	if side == blue {
		return s.Blue
	}
	return s.Green
}
func (s scope) valid() bool {
	if !token.MatchString(s.Run) || s.Namespace != namespace || !hashRE.MatchString(s.Attestation) {
		return false
	}
	seen := map[string]bool{}
	for _, i := range []identity{s.Blue, s.Green} {
		if !digestRE.MatchString(i.Image) {
			return false
		}
		_, digest, _ := strings.Cut(i.Image, "@")
		for _, u := range []string{digest[7:], i.Deployment, i.Assessment, i.Service} {
			if !token.MatchString(u) || seen[u] {
				return false
			}
			seen[u] = true
		}
	}
	return true
}

type rule struct {
	Schema     string    `json:"schema"`
	Advisory   string    `json:"advisory"`
	Component  string    `json:"component"`
	Affected   string    `json:"affected"`
	Fixed      string    `json:"fixed"`
	Scope      scope     `json:"scope"`
	Mode       string    `json:"mode"`
	Generation uint64    `json:"generation"`
	Issued     time.Time `json:"issuedAt"`
	Expires    time.Time `json:"expiresAt"`
}
type envelope struct{ Payload, Signature string }

func (r rule) valid() bool {
	return r.Schema == format && r.Advisory == advisory && r.Component == component && r.Affected == "v1.12.0" && r.Fixed == "v1.12.1" && r.Scope.valid() &&
		(r.Mode == "prepare" || r.Mode == "full" || r.Mode == "drain" && r.Scope.DrainAllowed) && r.Issued.UnixMicro() > 0 && r.Generation == uint64(r.Issued.UnixMicro()) && r.Expires.Equal(r.Issued.Add(ttl))
}
func issue(s scope, mode string, now time.Time, seed []byte) (*core.ConfigMap, error) {
	r := rule{format, advisory, component, "v1.12.0", "v1.12.1", s, mode, uint64(now.UnixMicro()), now.UTC(), now.UTC().Add(ttl)}
	if !r.valid() || len(seed) != ed25519.SeedSize {
		return nil, reject
	}
	p, _ := json.Marshal(r)
	data := map[string]string{"payload": b64.EncodeToString(p), "signature": b64.EncodeToString(ed25519.Sign(ed25519.NewKeyFromSeed(seed), p))}
	return &core.ConfigMap{TypeMeta: m.TypeMeta{APIVersion: "v1", Kind: "ConfigMap"}, ObjectMeta: m.ObjectMeta{Name: authority, Namespace: namespace}, Data: data}, nil
}
func (e envelope) verify(key ed25519.PublicKey) (rule, error) {
	var r rule
	p, ep := b64.DecodeString(e.Payload)
	sig, es := b64.DecodeString(e.Signature)
	if ep != nil || es != nil || len(key) != ed25519.PublicKeySize || len(p) > 16384 || !ed25519.Verify(key, p, sig) ||
		b64.EncodeToString(p) != e.Payload || b64.EncodeToString(sig) != e.Signature || strict(p, &r) != nil || !r.valid() {
		return rule{}, reject
	}
	canonical, _ := json.Marshal(r)
	if !bytes.Equal(canonical, p) {
		return rule{}, reject
	}
	return r, nil
}
func issueCLI(scopeFile, keyFile, mode string) error {
	b, err := os.ReadFile(scopeFile)
	if err != nil {
		return err
	}
	var s scope
	if strict(b, &s) != nil {
		return reject
	}
	st, err := os.Lstat(keyFile)
	if err != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 || st.Size() != 32 {
		return reject
	}
	seed, err := os.ReadFile(keyFile)
	if err != nil {
		return err
	}
	cm, err := issue(s, mode, time.Now(), seed)
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(cm)
}
