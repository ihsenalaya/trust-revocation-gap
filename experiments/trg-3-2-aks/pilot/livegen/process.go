// SPDX-License-Identifier: Apache-2.0
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"os"
	"time"
)

type intro struct {
	Self   actor
	Source string
}
type proposal struct {
	R     roster
	Proof string
}
type attestation struct {
	Actor                 actor
	Identity, Head, Phase string
	At                    stamp
}
type ack struct {
	Attestation attestation
	Proof       string
}
type barrier struct{ First, Second ack }

func makeAck(r roster, a actor, key ed25519.PrivateKey, x event, phase string) ack {
	s := attestation{a, hash(r), hash(x), phase, wall()}
	return ack{s, sign(key, "phase", s)}
}
func verifyAck(r roster, a actor, x event, phase string, s ack) {
	verify(a.Key, "phase", s.Attestation, s.Proof)
	check(s.Attestation == (attestation{a, hash(r), hash(x), phase, s.Attestation.At}) && s.Attestation.At.Lo > x.At.Hi)
}
func barrierAt(r roster, x event, phase string, u, v *wire) barrier {
	var b barrier
	u.get(&b.First)
	v.get(&b.Second)
	verifyAck(r, r.Client, x, phase, b.First)
	verifyAck(r, r.Target, x, phase, b.Second)
	return b
}
func authority(self actor, key, src ed25519.PrivateKey) {
	sourceKey := encode(src.Public().(ed25519.PublicKey))
	logrow("ready", intro{self, sourceKey})
	end := time.Now().Add(145 * time.Second)
	var r roster
	for {
		file, e := os.ReadFile("/release/roster")
		if e == nil {
			good(json.Unmarshal(file, &r))
			break
		}
		check(os.IsNotExist(e) && time.Now().Before(end))
		time.Sleep(25 * time.Millisecond)
	}
	r.valid()
	check(r.Journal == self && r.Source == sourceKey && r.Run == os.Getenv("RUN") && r.Image == os.Getenv("IMAGE") && r.JournalNamespace == os.Getenv("NS"))
	p := proposal{r, sign(key, "roster", r)}
	logrow("enrolled", p)
	u, v := dial(self, r.Client, 8081), dial(self, r.Target, 8081)
	defer u.tcp.Close()
	defer v.tcp.Close()
	u.put(p)
	v.put(p)
	j := journal{R: r}
	for g := uint64(1); g <= 3; g++ {
		x := issue(r, g, key, src)
		j.add(x)
		logrow("published", x)
		u.put(x)
		v.put(x)
		start := barrierAt(r, x, "loaded", u, v)
		logrow("loaded", start)
		u.put(start)
		v.put(start)
		logrow("done", barrierAt(r, x, "done", u, v))
	}
	logrow("sealed", hash(j.Records))
}
func endpoint(self actor, key ed25519.PrivateKey) {
	expected := actor{"journal", os.Getenv("AUTHORITY_UID"), os.Getenv("AUTHORITY_IP"), os.Getenv("AUTHORITY_KEY")}
	check(id.MatchString(expected.UID) && ip(expected.IP) && len(decode(expected.Key)) == 32)
	admin := listener(self, 8081)
	data := listener(self, 8080)
	logrow("ready", intro{self, ""})
	w := accept(admin, expected)
	defer w.tcp.Close()
	var p proposal
	w.get(&p)
	verify(expected.Key, "roster", p.R, p.Proof)
	r := p.R
	r.valid()
	check(r.Journal == expected && r.Source == os.Getenv("SOURCE_KEY") && r.Run == os.Getenv("RUN") && r.Image == os.Getenv("IMAGE") && r.Namespace == os.Getenv("NS"))
	a, b := r.Client, r.Target
	if self.Role == "target" {
		a, b = b, a
	}
	check(self == a)
	logrow("enrolled", p)
	out := dial(a, b, 8080)
	in := accept(data, b)
	defer out.tcp.Close()
	defer in.tcp.Close()
	j := journal{R: r}
	for g := uint64(1); g <= 3; g++ {
		var x event
		w.get(&x)
		j.add(x)
		logrow("loaded", hash(x))
		w.put(makeAck(r, a, key, x, "loaded"))
		var ready barrier
		w.get(&ready)
		verifyAck(r, r.Client, x, "loaded", ready.First)
		verifyAck(r, r.Target, x, "loaded", ready.Second)
		logrow("start", hash(ready))
		if g != 2 {
			pair := j.both(out, in, a, b, key)
			logrow("exchange", pair)
		} else {
			// Both peers have independently installed this signed REVOKED floor.
			logrow("revoked", hash(x))
		}
		w.put(makeAck(r, a, key, x, "done"))
	}
	logrow("sealed", hash(j.Records))
}
func admit() {
	check(os.Getenv("ROLE") == "journal" && len(os.Args) == 3)
	data := decode(os.Args[2])
	check(len(data) < 4096)
	var r roster
	good(json.Unmarshal(data, &r))
	r.valid()
	check(r.Journal.UID == os.Getenv("POD_UID") && r.Run == os.Getenv("RUN") && r.Image == os.Getenv("IMAGE"))
	f, e := os.OpenFile("/release/stage", os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	good(e)
	n, e := f.Write(data)
	good(e)
	check(n == len(data))
	good(f.Close())
	good(os.Link("/release/stage", "/release/roster"))
}
func main() {
	if len(os.Args) > 1 {
		check(os.Args[1] == "admit")
		admit()
		return
	}
	pub, key, e := ed25519.GenerateKey(rand.Reader)
	good(e)
	self := actor{os.Getenv("ROLE"), os.Getenv("POD_UID"), os.Getenv("POD_IP"), encode(pub)}
	check(ip(self.IP) && id.MatchString(self.UID) && name.MatchString(os.Getenv("RUN")))
	switch self.Role {
	case "journal":
		_, src, e := ed25519.GenerateKey(rand.Reader)
		good(e)
		authority(self, key, src)
	case "client", "target":
		endpoint(self, key)
	default:
		check(false)
	}
}
