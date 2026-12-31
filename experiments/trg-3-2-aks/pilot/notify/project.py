"""Build disposable variants of pinned images. Never touch the input trees."""
import hashlib
from pathlib import Path
import sys

HERE=Path(__file__).resolve().parent
LAB="src/trg-3-2-aks/pilot/notify/"
PINS={"agent":"8cfce27e43b9a13c7a3bee8e96132988b5ce69d61bef5e8b3de8750861487706",
      "integrated":"db6fd00ccf92aeb8143a34f3e1b569047a7ff6decc2612cfcb87a2dc4e8e9d3f",
      "control":"3dd9fb7e2957325ae6d01b8c8b6f23a89155ffc702751353303bdc34b2beaf16",
      "source":"2220d32602a258ec4352ff45a27494e6c5bbf500e863ada99d84acaee98f038b"}
def need(ok):
    if not ok: raise ValueError("unexpected build or patch input")
def once(body,old,new):
    need(body.count(old)==1)
    return body.replace(old,new)
def sha(b):return hashlib.sha256(b).hexdigest()
def sums(files):
    return "".join(sha(v)+"  "+k+"\n" for k,v in sorted(files.items())).encode()
def read(key):return (HERE/key).read_bytes().replace(b"\r\n",b"\n")
def source(raw):
    mark=b'start := time.Now()\n\t\tb, e := read()'
    return once(raw,mark,b'if after:=r.Header.Get("X-Trg32-After");after!=""{waitSource32(w,root,after,read);return}\n\t\t'+mark)

def project(kind,base,dst):
    files={p.relative_to(base).as_posix():p.read_bytes() for p in base.rglob("*") if p.is_file()}
    need(sha(sums(files))==PINS[kind])
    if kind=="source":
        files["source.go"]=source(files["source.go"])
        files["notify.go"]=read("source.go")
        files["notify_test.go"]=read("source_test.go")
    else:
        parts=("control","source") if kind=="integrated" else (kind,)
        for name in ("project.py",*(k+suffix for k in parts for suffix in (".go","_test.go"))):
            files[LAB+name]=read(name)
        s=files["compile.sh"]
        if kind in ("control","integrated"):
            mark=b'with src.with_name("build-pilot.sh").open("x") as f:'
            extra=b"""text=text.replace(anchor,'python3 -I -B "$here/../pilot/notify/project.py" stage control\\n'
    'gofmt -w internal/controller/{trg31,notify32,notify32_test}.go\\n'
    "go test -buildvcs=false -mod=readonly -count=1 -run '^Test(NV32|Hint32)' ./internal/controller\\n"+anchor)
"""
            if kind=="integrated":
                extra=b"""anchor="go build -trimpath -buildvcs=false -mod=readonly -ldflags '-s -w' -o operator32 ./cmd"
if text.count(anchor)!=1: raise ValueError("control hook")
"""+extra.replace(b"stage control",b"stage integrated").replace(b"^Test(NV32|Hint32)' ./internal/controller",b"^Test(TRG32|Hint32)' ./internal/controller ./cmd/trg32")
        else:
            mark=b'  "$CLANG" --version'
            extra=b'  python3 -I -B "$lab/pilot/notify/project.py" stage agent\n  gofmt -w main.go notify32*.go\n'
        files["compile.sh"]=once(s,mark,extra+mark)
    files["SHA256SUMS"]=sums({k:v for k,v in files.items() if k!="SHA256SUMS" and (kind=="source" or k!="Dockerfile")})
    dst.mkdir(mode=0o700,exist_ok=False)
    for k,v in files.items():
        p=dst/k
        p.parent.mkdir(parents=True,exist_ok=True)
        with p.open("xb") as out:out.write(v)
    print(kind,sha(sums(files)))

def stage(kind):
    if kind in ("control","integrated"):
        need(Path(".private-stage").is_file())
        if kind=="integrated":
            src=Path("cmd/trg32/source.go")
            src.write_bytes(source(src.read_bytes()))
            for suffix in (".go","_test.go"):
                with src.with_name("notify32"+suffix).open("xb") as h:
                    h.write(read("source"+suffix))
            kind="control"
        root=Path("internal/controller")
        p=root/"trg31.go"
        s=p.read_text()
        s=once(s,"type control31 struct {","type control31 struct {\n hint32 evidenceHint32")
        s=once(s,"err := c.step(sub)","c.hint32=evidenceHint32{}\n err := c.step(sub)")
        s=once(s,"subject, version, stamp, digest = sub, ver, t, h","subject, version, stamp, digest = sub, ver, t, h\n detected32=sample32()")
        s=once(s,"var version int64","var version int64\n var detected32 [3]int64")
        s=once(s,"if fresh {",'''if valid && (same || fresh) { c.hint32=evidenceHint32{cfg.url,digest} }
        if fresh {
            if json.NewEncoder(os.Stdout).Encode(map[string]any{"event":"trg32_verified","digest":digest,"sample":detected32})!=nil {failedTrace31.Inc()}''')
        i=s.index("backoff31.WithLabelValues(c.backend).Set(backoff.Seconds())")
        begin=s.index("select {",i)
        end=s.index("\n\t}",begin)
        need("case <-time.After(delay):" in s[begin:end])
        s=s[:begin]+'''if err!=nil { c.hint32=evidenceHint32{} }
        c.hint32.wait(ctx,delay,c.http,c.image)'''+s[end:]
    elif kind=="agent":
        root=Path(".")
        need((root/"pilot32renew.go").is_file())
        p=root/"main.go"
        s=p.read_text()
        s=once(s,"type service struct {","type service struct {\n notification32 uint64")
        s=once(s,"s.reading32.attach(event, reason)",'''s.reading32.attach(event, reason)
        if s.notification32>0 {event["notification_mono_ns"]=s.notification32}''')
        s=once(s,"due32 := time.Now().Add(time.Second)",'''watchCtx,cancelWatch:=context.WithCancel(ctx)
        defer cancelWatch()
        wake:=make(chan uint64,1)
        go s.api.notify32(watchCtx,wake)
        due32 := time.Now().Add(time.Second)''')
        s=once(s,"case t := <-tick.C:",'''case s.notification32=<-wake:
        case t := <-tick.C:
            s.notification32=0''')
        # A second extra cycle in the same nominal period is forbidden.
        s=once(s,"for ctx.Err() == nil {","extraUsed:=false\n for ctx.Err() == nil {")
        s=once(s,"if e = s.guard32.recheck(s.pending32, ctx, due32, bootTime, s.cycle); e != nil {",
            '''if !extraUsed && s.pending32.until!=0 {
             extraUsed=true
             if e = s.guard32.recheck(s.pending32, ctx, due32, bootTime, s.cycle); e != nil {''')
        end=s.index("case s.notification32=<-wake:")
        i=s.rindex("select {",0,end)
        s=s[:i]+"}\n"+s[i:]
        s=once(s,"s.notification32=0","s.notification32=0; extraUsed=false")
    else: raise ValueError(kind)
    for suffix in (".go","_test.go"):
        with (root/("notify32"+suffix)).open("xb") as out:out.write(read(kind+suffix))
    p.write_bytes(s.encode())

if __name__=="__main__":
    if len(sys.argv)==3 and sys.argv[1]=="stage":
        stage(sys.argv[2])
    elif len(sys.argv)==4:
        project(sys.argv[1],Path(sys.argv[2]).resolve(),Path(sys.argv[3]).resolve())
    else:raise SystemExit("project.py agent|integrated|control|source PARENT FRESH_DEST")
