// Test-only, excluded from the ACR context. No listener or socket is opened.
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"testing"
)

func TestFixture(t *testing.T) {
	if os.Getenv("SIGN_FOR_TEST") != "1" {
		t.Skip("fixtures only")
	}
	j, ka, kb := fixture(0)
	r := j.R
	jp, kj, _ := ed25519.GenerateKey(rand.Reader)
	r.Journal.Key = encode(jp)
	sp, ks, _ := ed25519.GenerateKey(rand.Reader)
	r.Source = encode(sp)
	j.R = r
	logs := map[string][]object{}
	row := func(role, k string, a any) {
		logs[role] = append(logs[role], object{"kind": k, "stamp": wall(), "data": a})
	}
	roster := proposal{r, sign(kj, "roster", r)}
	row("journal", "ready", intro{r.Journal, r.Source})
	row("target", "ready", intro{r.Target, ""})
	row("client", "ready", intro{r.Client, ""})
	for _, s := range []string{"journal", "client", "target"} {
		row(s, "enrolled", roster)
	}
	for i := 1; i <= 3; i++ {
		x := issue(r, uint64(i), kj, ks)
		j.add(x)
		row("journal", "published", x)
		for _, s := range []string{"client", "target"} {
			row(s, "loaded", hash(x))
		}
		loaded := barrier{makeAck(r, r.Client, ka, x, "loaded"), makeAck(r, r.Target, kb, x, "loaded")}
		row("journal", "loaded", loaded)
		for _, s := range []string{"client", "target"} {
			row(s, "start", hash(loaded))
		}
		if i == 2 {
			for _, s := range []string{"client", "target"} {
				row(s, "revoked", hash(x))
			}
		} else {
			makePair := func(aa actor, a, b ed25519.PrivateKey, n int) (exchange, exchange) {
				nonce := make([]byte, 24)
				_, _ = rand.Read(nonce)
				v := packet{hash(r), direction(aa), encode(nonce), i, wall(), j.grants()}
				q := signedPacket{v, sign(a, "tcp", v)}
				res := j.decide(q, aa, b)
				rx := exchange{socket{uint64(n), 8080, n}, q, res, wall()}
				tx := exchange{socket{uint64(n + 100), n, 8080}, q, res, wall()}
				return tx, rx
			}
			m, n := makePair(r.Client, ka, kb, 14001)
			a, b := makePair(r.Target, kb, ka, 14002)
			row("client", "exchange", pair{m, b})
			row("target", "exchange", pair{a, n})
		}
		row("journal", "done", barrier{makeAck(r, r.Client, ka, x, "done"), makeAck(r, r.Target, kb, x, "done")})
	}
	for _, s := range []string{"journal", "client", "target"} {
		row(s, "sealed", hash(j.Records))
	}
	good(os.WriteFile("fixtures.json", []byte(raw(logs)), 0600))
}
