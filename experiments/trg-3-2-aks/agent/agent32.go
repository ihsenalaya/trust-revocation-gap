//go:build linux

package main

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"golang.org/x/sys/unix"
	"trg31/agent/internal/fence32"
	"trg31/agent/internal/track32"
)

type evidence struct {
	authority fence32.Config
	store     *track32.Store
	lock      *os.File
}

// A projected Secret may have a kubelet-managed symlink. Verify ownership,
// size and mode against the actual open file, not just its published name.
func signingSeed(c fence32.Config) ([]byte, error) {
	f, e := os.Open("/var/run/trg32/ed25519.seed")
	if e != nil {
		return nil, e
	}
	defer f.Close()
	var st unix.Stat_t
	if unix.Fstat(int(f.Fd()), &st) != nil || st.Uid != 0 || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&0777 != 0400 || st.Size != ed25519.SeedSize {
		return nil, reject
	}
	b, e := io.ReadAll(io.LimitReader(f, ed25519.SeedSize+1))
	if e != nil || len(b) != ed25519.SeedSize {
		return nil, reject
	}
	pub := ed25519.NewKeyFromSeed(b).Public().(ed25519.PublicKey)
	encoded := base64.StdEncoding.EncodeToString(pub)
	if encoded == c.SourceKeyB64 || encoded == c.PublicKeyB64 {
		return nil, reject
	}
	return b, nil
}

func (s *service) startEvidence() (*evidence, error) {
	c, e := fence32.FromEnv(s.cfg.Namespace, s.cfg.Workload, s.cfg.Image, "C")
	if e != nil || !uid.MatchString(c.NamespaceUID) || !uid.MatchString(c.JournalUID) || !dns.MatchString(c.JournalNamespace) || !nameOK(c.JournalName) {
		return nil, reject
	}
	seed, e := signingSeed(c)
	if e != nil {
		return nil, e
	}
	defer clear(seed)
	base := os.Getenv("TRG32_STATE_DIR")
	if base == "" {
		base = "/var/lib/trg32"
	}
	if base != "/var/lib/trg32" || secureDir(base) != nil {
		return nil, reject
	}
	var fs unix.Statfs_t
	if unix.Statfs(base, &fs) != nil || fs.Type == unix.TMPFS_MAGIC || fs.Type == unix.OVERLAYFS_SUPER_MAGIC {
		return nil, reject
	}
	// Exclude the run, boot, key and Pod. Rotation and a changed journal
	// cannot silently create an empty high-water mark for an existing object.
	scope := hash([]string{c.ClusterUID, c.NamespaceUID, s.cfg.Namespace, s.cfg.Workload, s.cfg.Image, s.cfg.Node})
	path := filepath.Join(base, hex.EncodeToString(scope[:]))
	if e = os.Mkdir(path, 0700); e == nil {
		root, e := os.Open(base)
		if e != nil {
			return nil, e
		}
		defer root.Close()
		if e = root.Sync(); e != nil {
			return nil, e
		}
	} else if !os.IsExist(e) {
		return nil, e
	}
	if secureDir(path) != nil {
		return nil, reject
	}
	d, e := os.Open(path)
	if e != nil {
		return nil, e
	}
	var st unix.Stat_t
	if unix.Fstat(int(d.Fd()), &st) != nil || st.Mode&0777 != 0700 || unix.Flock(int(d.Fd()), unix.LOCK_EX|unix.LOCK_NB) != nil {
		d.Close()
		return nil, reject
	}
	j, e := track32.Open(path, c.ScopeHash(), s.session, os.Getenv("TRG32_RUN"), os.Getenv("TRG32_KEY_ID"), seed)
	if e != nil {
		d.Close()
		return nil, e
	}
	return &evidence{c, j, d}, nil
}

func (s *service) emit32(q *pins, l lease, event map[string]any) error {
	if s.proof == nil {
		if !q.readOnly {
			return reject
		}
		return s.output.Encode(event)
	}
	if q.validate(l.Parent) != nil {
		return reject
	}
	owners := hash([]string{text(l.Anchor), text(l.Decision), text(l.Workload), text(l.Assessment)})
	event["record_sha256"] = s.proof.store.RecordFor(l.Generation, hex.EncodeToString(owners[:]))
	event["object_sha256"] = objectSHA
	event["proof_sha256"] = hex.EncodeToString(l.Proof[:])
	event["anchor_uid"], event["decision_uid"] = text(l.Anchor), text(l.Decision)
	return s.proof.store.Put(event, os.Stdout)
}

func (a *api) journal(ctx context.Context, c fence32.Config) (cm, uint64, error) {
	var current struct {
		Metadata   metadata
		Data       map[string]string
		BinaryData map[string][]byte
		Immutable  bool
	}
	_, end, e := a.get(ctx, "/api/v1/namespaces/"+c.JournalNamespace+"/configmaps/"+c.JournalName, &current)
	doc := cm{current.Metadata, current.Data}
	if current.Immutable || len(current.BinaryData) > 0 {
		return cm{}, 0, reject
	}
	if e != nil || !valid(doc.Metadata, c.JournalNamespace, c.JournalName) || doc.Metadata.UID != c.JournalUID || len(doc.Metadata.OwnerReferences) != 0 {
		return cm{}, 0, reject
	}
	return doc, end, nil
}

// Bracket existing API reads with the signed authority, pinning its UID and
// opaque resourceVersion. Never authorize from a local checkpoint alone.
func (s *service) decision32(ctx context.Context) (assessment, response, error) {
	c := s.proof.authority
	begin := mono()
	first, _, e := s.api.journal(ctx, c)
	if e != nil {
		return assessment{}, response{}, reject
	}
	if s.notice(first, time.Now()) != nil {
		return assessment{}, response{}, reject
	}
	ata, r, e := s.api.decision(ctx)
	if e != nil {
		return assessment{}, response{}, reject
	}
	fresh, end, e := s.api.journal(ctx, c)
	if e != nil || s.notice(fresh, time.Now()) != nil || ctx.Err() != nil || end < r.Received || verifyJournal(c, first, fresh, r, time.Now()) != nil {
		return assessment{}, response{}, reject
	}
	r.Requested = begin
	r.Received = end
	return ata, r, nil
}

func (s *service) notice(doc cm, now time.Time) error {
	c := s.proof.authority
	rec, err := c.Open(doc.Metadata.UID, doc.Data, now)
	if err != nil {
		return err
	}
	if rec.State == "TRUSTED" {
		return nil
	}
	if rec.Decided.UnixNano() <= 0 || rec.Version < 0 {
		return reject
	}
	return s.proof.store.NoteDenial(track32.Withdrawal{Generation: rec.Generation, Version: uint64(rec.Version),
		Decided: uint64(rec.Decided.UnixNano()), Record: track32.SHA([]byte(doc.Data["record"]))})
}

func verifyJournal(c fence32.Config, first, fresh cm, r response, now time.Time) error {
	for _, x := range []cm{first, fresh} {
		if !valid(x.Metadata, c.JournalNamespace, c.JournalName) || x.Metadata.UID != c.JournalUID || len(x.Metadata.OwnerReferences) != 0 {
			return reject
		}
	}
	if first.Metadata.ResourceVersion != fresh.Metadata.ResourceVersion || hash(first.Data) != hash(fresh.Data) {
		return reject
	}
	receipt, e := c.VerifyDecision(fresh.Metadata.UID, fresh.Data, r.Record, now)
	if e != nil || strconv.FormatUint(receipt.Generation, 10) != r.Data["generation"] || receipt.State != r.Data["state"] ||
		receipt.Expires.UTC().Format(time.RFC3339Nano) != r.Data["expiresAt"] {
		return reject
	}
	return nil
}

func (s *service) remember(r response, at moment) (uint64, error) {
	var rec fence32.Record
	if json.Unmarshal([]byte(r.Record), &rec) != nil || rec.Version < 0 {
		return 0, reject
	}
	dec, e := date(r.Data["decidedAt"])
	if e != nil {
		return 0, e
	}
	exp, e := date(r.Data["expiresAt"])
	if e != nil {
		return 0, e
	}
	owners := hash([]string{r.Anchor, r.UID, r.Data["workloadUID"], r.Data["assessmentUID"]})
	d := track32.Floor{
		Boot: s.cfg.Boot, Owners: hex.EncodeToString(owners[:]), Record: track32.SHA([]byte(r.Record)),
		Generation: rec.Generation, Decided: dec, Expires: exp, Version: uint64(rec.Version), Trusted: rec.State == "TRUSTED",
	}
	if d.Trusted {
		if dec > at.UTC || at.UTC >= exp || exp-at.UTC <= uint64(5*time.Millisecond) || at.Boot > ^uint64(0)-(exp-at.UTC) {
			return 0, reject
		}
		// Reserve the entire uncertainty allowed by the clock protocol.
		d.Deadline = at.Boot + (exp - at.UTC) - uint64(5*time.Millisecond)
	}
	return s.proof.store.Advance(d, at.Boot)
}

// Report or write failure never authorizes another Pod. Emergency denial
// targets only already verified links of this scope; it issues no PASS.
func (s *service) stopGrant(q *pins, l lease) error {
	if q.readOnly {
		return reject
	}
	_, _, e := q.replace(l.deny())
	if e != nil {
		return e
	}
	return reject
}

// Called with the exclusive gate lock. Iterate all readable pins after an
// issuance fault, ignoring foreign and invalid objects. The local TTL is still
// the only bound if bpffs or the agent itself becomes unavailable.
func (s *service) emergencyClose() {
	dirs, e := os.ReadDir(pinBase)
	if e != nil {
		return
	}
	for _, d := range dirs {
		if !d.IsDir() || !uid.MatchString(d.Name()) {
			continue
		}
		q, l, e := acquire(s.spec, s.cfg, d.Name(), false)
		if e != nil {
			continue
		}
		if l.Grant != 0 || l.Pending != 0 {
			_, _, _ = q.replace(l.deny())
		}
		q.close()
	}
}
