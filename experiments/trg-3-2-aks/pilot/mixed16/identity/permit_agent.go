//go:build linux

// The one-way channel contains only the last envelope already committed
// by track32 and written to stdout. Never publish from the observer path.
package main

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

const permitDir = "/app-auth"
const permitName = "permit.json"

type permitWriter struct{}

func (permitWriter) Write(data []byte) (int, error) {
	if e := writePermit(permitDir, data); e != nil {
		return 0, e
	}
	return len(data), nil
}

func writePermit(root string, b []byte) error {
	if len(b) == 0 || len(b) > 32769 || b[len(b)-1] != '\n' {
		return reject
	}
	// Only the dedicated agent has a writable mount. Check the directory on
	// every use. The peer can never read a partially written permit.
	dir, err := os.Open(root)
	if err != nil {
		return err
	}
	defer dir.Close()
	var st unix.Stat_t
	if unix.Fstat(int(dir.Fd()), &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Uid != 0 || st.Mode&0777 != 0755 {
		return reject
	}
	if unix.Flock(int(dir.Fd()), unix.LOCK_EX|unix.LOCK_NB) != nil {
		return reject
	}
	entries, e := dir.ReadDir(-1)
	if e != nil || len(entries) > 1 {
		return reject
	}
	dest := filepath.Join(root, permitName)
	if len(entries) == 1 {
		if entries[0].Name() != permitName || !entries[0].Type().IsRegular() {
			return reject
		}
		var entry unix.Stat_t
		if unix.Lstat(dest, &entry) != nil || entry.Mode&unix.S_IFMT != unix.S_IFREG || entry.Mode&0777 != 0444 || entry.Nlink != 1 || entry.Uid != 0 {
			return reject
		}
	}
	f, e := os.CreateTemp(root, ".permit-")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	if _, e = f.Write(b); e == nil {
		e = f.Sync()
	}
	if e == nil {
		e = f.Chmod(0444)
	}
	if err = f.Close(); e == nil {
		e = err
	}
	if e != nil {
		return e
	}
	if e = os.Rename(f.Name(), dest); e != nil {
		return e
	}
	return dir.Sync()
}

type permitEnvelope struct {
	Schema    string
	KeyID     string `json:"key_id"`
	Payload   []byte
	Signature []byte
}
type permitIdentity struct {
	Run     string
	Pod     string `json:"pod_uid"`
	Image   string
	BootID  string `json:"boot_id"`
	Applied bool
	Allow   bool
	Pending bool
}

func deniedPermit32(b []byte, key ed25519.PublicKey, run, pod, image, boot string) bool {
	var env permitEnvelope
	var p permitIdentity
	kid := sha256.Sum256(key)
	return len(key) == ed25519.PublicKeySize && len(b) > 0 && len(b) <= 32769 &&
		json.Unmarshal(b, &env) == nil && env.Schema == "trg32-agent/v1" && env.KeyID == hex.EncodeToString(kid[:]) &&
		ed25519.Verify(key, env.Payload, env.Signature) && json.Unmarshal(env.Payload, &p) == nil &&
		p.Run == run && p.Pod == pod && p.Image == image && p.BootID == boot && p.Applied && !p.Allow && !p.Pending
}

func (s *service) clearPermit(ctx context.Context, pod, ns string) error {
	run := os.Getenv("TRG32_RUN")
	if os.Getenv("TRG32_RETIREE") != "1" || !uid.MatchString(pod) || pod != os.Getenv("TRG32_TARGET_POD_UID") ||
		!uid.MatchString(ns) || ns != os.Getenv("TRG32_NAMESPACE_UID") || run != os.Getenv("TRG32_JOURNAL_NAME") ||
		(run != "trg32-pilot-c-16" && run != "trg32-pilot-c-17") {
		return reject
	}
	key, e := base64.StdEncoding.Strict().DecodeString(os.Getenv("TRG32_AGENT_PUBLIC"))
	if e != nil || len(key) != ed25519.PublicKeySize {
		return reject
	}
	root, e := os.Open(permitDir)
	if e != nil {
		return e
	}
	defer root.Close()
	var dir unix.Stat_t
	if unix.Fstat(int(root.Fd()), &dir) != nil || dir.Mode&unix.S_IFMT != unix.S_IFDIR || dir.Uid != 0 || dir.Mode&0777 != 0755 {
		return reject
	}
	if unix.Flock(int(root.Fd()), unix.LOCK_EX|unix.LOCK_NB) != nil {
		return reject
	}
	api, e := newAPI(s.cfg)
	if e != nil {
		return e
	}
	var meta struct{ Metadata metadata }
	var list struct {
		Items    []podRecord
		Metadata struct{ Continue, ResourceVersion string }
	}
	if _, _, e = api.get(ctx, "/api/v1/namespaces/"+s.cfg.Namespace, &meta); e != nil || meta.Metadata.Name != s.cfg.Namespace {
		return reject
	}
	if _, _, e = api.get(ctx, api.base()+"pods", &list); e != nil || list.Metadata.ResourceVersion == "" || list.Metadata.Continue != "" ||
		len(list.Items) != 0 || !emptyEvidence(ns, pod, meta.Metadata, list.Items) {
		return reject
	}
	entries, e := root.ReadDir(-1)
	if e != nil || len(entries) > 1 {
		return reject
	}
	if len(entries) == 1 {
		if entries[0].Name() != permitName || !entries[0].Type().IsRegular() {
			return reject
		}
		f, err := openBelow(root, permitName, unix.O_RDONLY)
		if err != nil {
			return err
		}
		defer f.Close()
		var st, latest unix.Stat_t
		if unix.Fstat(int(f.Fd()), &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Uid != 0 || st.Nlink != 1 || st.Mode&0777 != 0444 {
			return reject
		}
		data, err := io.ReadAll(io.LimitReader(f, 32770))
		if err != nil || !deniedPermit32(data, key, run, pod, s.cfg.Image, s.cfg.Boot) || ctx.Err() != nil {
			return reject
		}
		if unix.Fstatat(int(root.Fd()), permitName, &latest, unix.AT_SYMLINK_NOFOLLOW) != nil || latest.Ino != st.Ino || latest.Dev != st.Dev {
			return reject
		}
		if e = unix.Unlinkat(int(root.Fd()), permitName, 0); e != nil {
			return e
		}
		if e = root.Sync(); e != nil {
			return e
		}
	}
	rest, e := os.ReadDir(permitDir)
	if e != nil || len(rest) != 0 {
		return reject
	}
	_, e = fmt.Fprintln(os.Stdout, "trg32-permit-cleared")
	return e
}
