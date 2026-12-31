"""Apply only to a disposable copy of the integrated parallel build."""
import hashlib
from pathlib import Path
import shutil

here=Path(__file__).resolve().parent
if Path.cwd().name!='isolated' or 'resume39' not in Path.cwd().parts:
    raise ValueError('use a disposable build')
def patch(name,sha,edits):
    p=Path(name)
    if hashlib.sha256(p.read_bytes()).hexdigest()!=sha:
        raise ValueError(name)
    text=p.read_text()
    for before,after in edits:
        if text.count(before)!=1:
            raise ValueError(before)
        text=text.replace(before,after)
    p.write_text(text)

patch('native.go','e19ed18a3bf3c9bb054361bb6ab5b3b549e038d9ba305ad0f9fe0d3e0438d7a1',[
    ('counts func() [2]counters) func(uint64)', 'counts func() [2]counters, hint39 *route39) func(uint64)'),
    ('store, e := track32.Open', 'hint39.key=priv\nstore, e := track32.Open'),
    ('checkRV(raw.Binding.AssessmentUID == b.Assessment && raw.Binding.WorkloadUID == dep)',
     '''checkRV(raw.Binding.AssessmentUID == b.Assessment && raw.Binding.WorkloadUID == dep)
        hint39.activation(active,hi,fence32.SHA(r.Record))''')])

patch('exercise.go','d6a3e015afcd3631808efaa0d29571d8405cff0c135bacbec8b8e6fd6caf96dc',[
    ('"context"', '"context"\n "encoding/base64"\n "crypto/ed25519"'),
    ('func main() {','func main() {\nif len(os.Args)>1 && os.Args[1]=="check39" {checkRoute39();return}'),
    ('if env("FAMILY") == "integrated" {','checkRV(env("FAMILY")=="integrated")\nn:=&route39{at:started}\n{'),
    ('cid, q, &current, counts)', 'cid, q, &current, counts,n)'),
    ('checkRV(exchange(ips[role], "18182", string(body)) == "OK")','''if role=="client" {
            var pl map[string]json.RawMessage
            must(json.Unmarshal(body,&pl))
            pl["route39"],e=json.Marshal(map[string]any{"public":base64.StdEncoding.EncodeToString(n.key.Public().(ed25519.PublicKey)), "first":n.initial})
            must(e)
            msg,err:=json.Marshal(pl)
            must(err)
            n.connect(ips[role],string(msg))
            defer n.conn.Close()
        } else {
            checkRV(exchange(ips[role], "18182", string(body)) == "OK")
        }''')])
shutil.copyfile(here/'notify39.go','notify39.go')
