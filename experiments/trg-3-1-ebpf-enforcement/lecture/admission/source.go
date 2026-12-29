package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

const root = "/state"

type statement struct {
	Subject  string `json:"subject"`
	Status   string `json:"status"`
	Version  int64  `json:"version"`
	IssuedAt string `json:"issued_at"`
	Reason   string `json:"reason"`
}
type signed struct {
	Statement statement `json:"statement"`
	Bytes     string    `json:"payload_b64"`
	Signature string    `json:"signature_b64"`
	Public    string    `json:"signing_key_b64"`
	Hash      string    `json:"payload_sha256"`
}

func must(e error) {
	if e != nil {
		log.Fatal(e)
	}
}
func sign(seed []byte, image, state string, now time.Time, previous int64) (signed, error) {
	if !digest.MatchString(image) || len(seed) != ed25519.SeedSize || now.UnixNano() <= previous || (state != "trusted" && state != "revoked") {
		return signed{}, fmt.Errorf("non monotonous or malformed command")
	}
	key := ed25519.NewKeyFromSeed(seed)
	t := statement{image, state, now.UnixNano(), now.UTC().Format(time.RFC3339Nano), "TRG31 laboratory"}
	b, e := json.Marshal(t)
	enc := base64.StdEncoding.EncodeToString
	return signed{t, enc(b), enc(ed25519.Sign(key, b)), enc(key.Public().(ed25519.PublicKey)), fmt.Sprintf("%x", sha256.Sum256(b))}, e
}
func atomicFile(path string, b []byte) {
	f, e := os.CreateTemp(root, "issue-")
	must(e)
	_, e = f.Write(b)
	must(e)
	must(f.Sync())
	must(f.Close())
	must(os.Rename(f.Name(), path))
	d, e := os.Open(root)
	must(e)
	must(d.Sync())
	must(d.Close())
}
func publish(action string) {
	lock, e := os.OpenFile(root+"/write.lock", os.O_CREATE|os.O_RDWR, 0600)
	must(e)
	defer lock.Close()
	must(syscall.Flock(int(lock.Fd()), syscall.LOCK_EX))
	path := filepath.Join(root, "latest")
	b, e := os.ReadFile(path)
	var prev signed
	if e == nil {
		must(json.Unmarshal(b, &prev))
	} else if !os.IsNotExist(e) {
		must(e)
	}
	if action == "renew" {
		if prev.Statement.Status != "trusted" {
			return
		}
		// A stopped source may not silently turn an expired trust into a fresh decision.
		t, e := time.Parse(time.RFC3339Nano, prev.Statement.IssuedAt)
		must(e)
		if time.Since(t) > 8*time.Second {
			return
		}
		action = "trusted"
	}
	seed, e := os.ReadFile("/signer/seed")
	must(e)
	value, e := sign(seed, os.Getenv("TRG31_IMAGE"), action, time.Now(), prev.Statement.Version)
	must(e)
	b, e = json.Marshal(value)
	must(e)
	f, e := os.OpenFile(root+"/issued.jsonl", os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
	must(e)
	_, e = f.Write(append(b, '\n'))
	must(e)
	must(f.Sync())
	must(f.Close())
	atomicFile(path, b)
	log.Printf("committed %s v%d sha=%s utc_ns=%d", action, value.Statement.Version, value.Hash, time.Now().UnixNano())
}
func issue() {
	if len(os.Args) != 3 || (os.Args[2] != "trusted" && os.Args[2] != "revoked") {
		log.Fatal("expected explicit decision")
	}
	publish(os.Args[2])
}
func sourceHandler(image string, read func() ([]byte, error)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || r.URL.Path != "/evidence/"+image || r.URL.RawQuery != "" {
			http.NotFound(w, r)
			return
		}
		start := time.Now()
		b, e := read()
		if e != nil {
			http.Error(w, "no current evidence", 503)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "application/json")
		_, e = w.Write(b)
		log.Printf("read utc_ns=%d elapsed_ns=%d ok=%v object_sha=%x", start.UnixNano(), time.Since(start).Nanoseconds(), e == nil, sha256.Sum256(b))
	})
}
func signer() {
	image := os.Getenv("TRG31_IMAGE")
	if !digest.MatchString(image) {
		log.Fatal("image")
	}
	go func() {
		for range time.NewTicker(4 * time.Second).C {
			publish("renew")
		}
	}()
	h := sourceHandler(image, func() ([]byte, error) { return os.ReadFile(root + "/latest") })
	s := http.Server{Addr: ":8080", Handler: h, ReadHeaderTimeout: time.Second, ReadTimeout: time.Second, WriteTimeout: time.Second}
	log.Fatal(s.ListenAndServe())
}
