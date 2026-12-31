// SPDX-License-Identifier: Apache-2.0
package main

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"io"
	"log"
	"os"
	"regexp"
	"strconv"
	"syscall"
	"time"

	"grant/fence32"
)

var digest = regexp.MustCompile("^[a-z0-9._:/-]+@sha256:[a-f0-9]{64}$")

const ackFile = root + "/grant-ack"

type receipt struct {
	UID, RV, Again, AnchorUID, Anchor, ChannelUID string
	Data, Channel                                 map[string]string
}

func scope() (fence32.Config, string, string, error) {
	c, e := fence32.FromEnv(os.Getenv("TRG31_NAMESPACE"), os.Getenv("TRG31_WORKLOAD"), os.Getenv("TRG31_IMAGE"), os.Getenv("TRG31_BACKEND"))
	return c, os.Getenv("TRG32_ASSESSMENT_UID"), os.Getenv("TRG32_WORKLOAD_UID"), e
}

// Only the journal record is signed. RV, anchor and projected channel are
// cross-checks from the driver's double read, not independent signatures.
func matches(c fence32.Config, ata, dep string, prev signed, doc []byte, now time.Time) bool {
	var a receipt
	if len(doc) > 32768 || json.Unmarshal(doc, &a) != nil || a.RV == "" || a.Again != a.RV || a.AnchorUID == "" ||
		a.ChannelUID == "" || a.ChannelUID == a.AnchorUID || a.ChannelUID == a.UID || a.AnchorUID == a.UID {
		return false
	}
	if _, err := c.Verify(a.UID, a.Data, a.Anchor, now); err != nil {
		return false
	}
	rec, err := c.Open(a.UID, a.Data, now)
	if err != nil {
		return false
	}
	pub, e := base64.StdEncoding.Strict().DecodeString(c.SourceKeyB64)
	s := prev.Statement
	if e != nil || !verifyPrior32(ed25519.PublicKey(pub), prev) || s.Subject != c.Image || s.Status != "trusted" ||
		!c.Accept(ata, dep, s.Status, s.Reason, false) || rec.Binding.AssessmentUID != ata || rec.Binding.WorkloadUID != dep ||
		rec.Version != s.Version || rec.Version != rec.Issued.UnixNano() ||
		rec.Issued.UTC().Format(time.RFC3339Nano) != s.IssuedAt || rec.Digest != prev.Hash {
		return false
	}
	d := a.Channel
	return len(d) == 9 && d["generation"] == strconv.FormatUint(rec.Generation, 10) && d["operational"] == "applied" &&
		d["state"] == "TRUSTED" && d["backend"] == c.Backend && d["image"] == c.Image &&
		d["assessmentUID"] == ata && d["workloadUID"] == dep &&
		d["decidedAt"] == rec.Decided.UTC().Format(time.RFC3339Nano) && d["expiresAt"] == rec.Expires.UTC().Format(time.RFC3339Nano)
}

// Called under the original source writer lock. The initial explicit grant
// cannot disappear behind a renewal before its own signed commit is observed.
func acknowledged(prev signed) bool {
	c, a, d, e := scope()
	if e != nil || prev.Statement.Status != "trusted" {
		return false
	}
	renewal, e := c.Reason(a, d, "renew")
	if e == nil && prev.Statement.Reason == renewal {
		return true
	} // issueReason32 verifies the prior signature.
	doc, e := os.ReadFile(ackFile)
	if e == nil && matches(c, a, d, prev, doc, time.Now()) {
		return true
	}
	log.Printf("awaiting signed grant receipt version=%d", prev.Statement.Version)
	return false
}

func acknowledge() {
	raw, e := io.ReadAll(io.LimitReader(os.Stdin, 32769))
	must(e)
	lock, e := os.OpenFile(root+"/write.lock", os.O_CREATE|os.O_RDWR, 0600)
	must(e)
	defer lock.Close()
	must(syscall.Flock(int(lock.Fd()), syscall.LOCK_EX))
	latest, e := os.ReadFile(root + "/latest")
	must(e)
	var prev signed
	must(json.Unmarshal(latest, &prev))
	c, a, d, e := scope()
	must(e)
	if !matches(c, a, d, prev, raw, time.Now()) {
		log.Fatal("acknowledgement rejected")
	}
	atomicFile(ackFile, raw)
	log.Printf("acknowledged version=%d", prev.Statement.Version)
}
func main() {
	if len(os.Args) == 2 && os.Args[1] == "signer" {
		signer()
		return
	}
	if len(os.Args) == 2 && os.Args[1] == "ack" {
		acknowledge()
		return
	}
	if len(os.Args) == 3 && os.Args[1] == "issue" {
		issue()
		return
	}
	log.Fatal("expected signer, issue or ack")
}
