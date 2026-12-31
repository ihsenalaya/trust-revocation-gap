//go:build linux

package main

import (
    "bufio"
    "crypto/ed25519"
    "crypto/sha256"
    "encoding/base64"
    "encoding/hex"
    "encoding/json"
    "fmt"
    "net"
    "os"
    "time"
)

// This one-shot hint can only route future TCP operations. It cannot grant
// access, modify the map, release a rule or clear any traffic already sent.
const domain39 = "TRG32/route39/v1|"

type route39 struct {
    conn net.Conn
    key ed25519.PrivateKey
    initial, denied uint64
    at uint64
}
type message39 struct {
    Run string `json:"run"`
    Client string `json:"client"`
    Target string `json:"target"`
    At uint64 `json:"at"`
    Prev uint64 `json:"prev"`
    Denied uint64 `json:"denied"`
    Generation uint64 `json:"generation"`
    Active uint64 `json:"active"`
    Sent uint64 `json:"sent"`
    Until uint64 `json:"until"`
    Record string `json:"record"`
}
type notice39 struct {
    Data string `json:"data"`
    Sig string `json:"signature"`
}
func digest39(v string) string {
    x:=sha256.Sum256([]byte(v))
    return hex.EncodeToString(x[:])
}
func (n *route39) connect(ip, body string) {
    c,e:=net.DialTimeout("tcp4",net.JoinHostPort(ip,"18182"),2*time.Second)
    must(e)
    n.conn=c
    must(c.SetDeadline(time.Now().Add(4*time.Second)))
    _,e=fmt.Fprintln(c,body)
    must(e)
    r,e:=bufio.NewReader(c).ReadString('\n')
    must(e)
    checkRV(r=="OK\n")
    must(c.SetDeadline(time.Time{}))
}
func (n *route39) activation(a lease, hi uint64, digest string) {
    if n.initial==0 {
        checkRV(a.Grant==1 && a.Generation>0)
        n.initial=a.Generation
        return
    }
    if a.Grant==0 {
        checkRV(a.Generation==n.initial+1 && n.denied==0)
        n.denied=a.Generation
        return
    }
    checkRV(n.conn!=nil && n.denied==n.initial+1 && a.Generation==n.denied+1 &&
        a.Grant==1 && a.Pending==0 && bootTime()<a.Deadline)
    m:=message39{env("RUN"),digest39(env("CLIENT_UID")),digest39(env("TARGET_UID")),n.at,
        n.initial,n.denied,a.Generation,hi,mono(),a.Deadline,digest}
    b,e:=json.Marshal(m)
    must(e)
    enc:=base64.StdEncoding.EncodeToString
    pkt:=notice39{enc(b),enc(ed25519.Sign(n.key,append([]byte(domain39),b...)))}
    must(n.conn.SetWriteDeadline(time.Now().Add(180*time.Millisecond)))
    must(json.NewEncoder(n.conn).Encode(pkt))
    trace("route_sent",map[string]any{"packet":pkt})
}
// Started by the non-root client before the stream. No Kubernetes token or
// permission to read the map. Accept exactly one signed packet from the
// agent whose public key was bound at plan delivery.
func checkRoute39() {
    checkRV(len(os.Args)==3)
    pub,e:=base64.StdEncoding.DecodeString(os.Args[2])
    must(e)
    checkRV(len(pub)==ed25519.PublicKeySize)
    var pkt notice39
    must(json.NewDecoder(os.Stdin).Decode(&pkt))
    raw,e:=base64.StdEncoding.DecodeString(pkt.Data)
    must(e)
    sig,e:=base64.StdEncoding.DecodeString(pkt.Sig)
    must(e)
    checkRV(ed25519.Verify(pub,append([]byte(domain39),raw...),sig))
    var m message39
    must(json.Unmarshal(raw,&m))
    checkRV(m.Run==env("RUN") && m.Client==digest39(env("POD")) &&
       m.Prev>0 && m.Denied==m.Prev+1 && m.Generation==m.Denied+1 && m.Generation!=0 &&
       m.At<m.Active && m.Active<=m.Sent && m.Sent<=mono() && bootTime()<m.Until)
    must(json.NewEncoder(os.Stdout).Encode(m))
}
