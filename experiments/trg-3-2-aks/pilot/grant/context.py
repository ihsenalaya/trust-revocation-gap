"""Build only the source and its acknowledgement reader using the standard library."""
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import pinned as p

def assemble(dst):
    root=p.HERE.parents[1]
    ctl=root/'controller'
    src=p.get(root.parent/'trg-3-1-ebpf-enforcement/lecture/admission/source.go','b294da389856e151d20f5a9f841727322d3983e2bc4938274536d3863983f813')
    helper=p.get(ctl/'admission32.go','bd6a86dff2cc7f0d1cfe30420a238e1265b0274339570aaf24d93b1f4ee4249e')
    helper=helper[helper.index('func issueReason32('):]
    for old,new in (
        ('now time.Time, previous int64)', 'now time.Time, previous int64, reason string)'),
        ('"TRG31 laboratory"', 'reason'),
        ('if action == "renew" {','wasRenew:=action=="renew"\n if wasRenew {'),
        ('value, e := sign(seed,','reason,e:=issueReason32(seed,wasRenew,action,prev)\n must(e)\n value, e := sign(seed,'),
        ('action, time.Now(), prev.Statement.Version)','action, time.Now(), prev.Statement.Version, reason)'),
        ('if time.Since(t) > 8*time.Second {','if time.Since(t) > 8*time.Second || !acknowledged(prev) {')):
        src=p.one(src,old,new)
    files={'source.go':src,'intent.go':'package main\nimport ("crypto/ed25519";"encoding/base64";"encoding/json";"os";"grant/fence32")\n'+helper,
           'go.mod':'module grant\n\ngo 1.27.5\n',
           'fence32/intent.go':p.get(ctl/'fence32/intent.go','da774d79973162e1f79281878722c480afc8874a5bf74b46fe05ddf20bfa6682'),
           'fence32/fence.go':p.get(ctl/'fence32/fence.go','d566efa189eb866206d0148f6887dde636ae67c44009ef6b0464c52721b7f3b6')}
    for name in ('ack.go','ack_test.go','Dockerfile'):
        files[name]=(p.HERE/name).read_bytes().replace(b'\r\n',b'\n').decode()
    dst.mkdir(mode=0o700,parents=False,exist_ok=False)
    (dst/'fence32').mkdir()
    for k,data in files.items():(dst/k).write_bytes(data.encode())
    sums=''.join(p.sha(files[k].encode())+'  '+k+'\n' for k in sorted(files)).encode()
    (dst/'SHA256SUMS').write_bytes(sums)
    print('grant-1',p.sha(sums))

if __name__=='__main__':assemble(Path(sys.argv[1]))
