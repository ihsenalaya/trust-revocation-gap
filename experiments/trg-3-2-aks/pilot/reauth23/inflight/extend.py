"""Instrument the isolated sync21 experiment on copies only."""
from pathlib import Path
import hashlib,shutil,sys
D=Path(__file__).resolve().parent
sys.path.insert(0,str(D))
from patch import one,apply
t=Path(sys.argv[1])
img=t/'image'
writer=t/'driver/writer.go'
reader=img/'reader.py'

s=writer.read_text()
s=one(s,'step:=func(g uint64,allow uint64,why string){','''step:=func(g uint64,allow uint64,why string){
  // Independent of the reader clock. Timestamp before command signing, not at permit delivery.
  start:=mono()
  decision:=enc([]any{"local",env("MODE"),g,allow,start,s.baseline})
  signature:=ed25519.Sign(key,decision)
  if !ed25519.Verify(pub,decision,signature) || last.Generation+1!=g {panic("local decision")}
  if g>=33 && g<=38 {_,e=conn.Write([]byte("N"));must(e)}
  dispatch:=mono()''')
s=one(s,'if last.Generation!=g || last.Grant!=allow {panic("generation mismatch")}',
'''if last.Generation!=g || last.Grant!=allow {panic("generation mismatch")}
  s.log([]any{"command",decision,signature,dispatch,mono()})''')
s=one(s,' step(33,0,"denied")',''' for g:=33;g<=38;g++ {
  _,e=conn.Read(ping[:]);must(e)
  if ping[0]!='N' {panic("race control")}
  step(uint64(g),1,"trusted")
  _,e=conn.Write([]byte("K"));must(e)
 }
 _,e=conn.Read(ping[:]);must(e)
 if ping[0]!='X' {panic("no withdrawal request")}
 step(39,0,"denied")''')
s=one(s," if ping[0]!='Z'",''' if ping[0]!='R' {panic("no restore request")}
 step(40,1,"trusted")
 _,e=conn.Write([]byte("R"));must(e)
 _,e=conn.Read(ping[:]);must(e)
 if ping[0]!='Z' ''')
writer.write_text(s)
if hashlib.sha256(reader.read_bytes()).hexdigest()!='62ecbd45dbfdf7f1b3bf14cc63452f8ec3ef56e10ca9b2b9306d81ec78367500':
    raise ValueError('reader provenance')
s=reader.read_text()
i=s.index('        op=peers[src].issue(')
j=s.index("if __name__=='__main__':")
s=s[:i]+'''        tx,rx=exchange(msg,tx,rx)
    if mode=='persistent':
        streams[src]=(tx,rx)

'''+(D/'exchange.py').read_text()+'\n\n'+s[j:]
s=s[:s.index("    if control.recv(1)!=b'X'")]+(D/'tail.inc').read_text()
reader.write_text(s)
operations=img/'operations.py'
operations.write_text(apply('operations.py',operations.read_text()))
shutil.copyfile(D/'hold.py',img/'hold.py')
sys.path.insert(0,str(D.parents[1]/'recover19/app'))
import build
sys.path.insert(0,str(D.parent))
import gate
files=build.files()
for name in ['operations.py','probe.py']:
    patched=apply(name,gate.apply(name,files[name].decode()))
    compile(patched,name,'exec')
    if name=='operations.py' and patched!=operations.read_text():
        raise ValueError('production reader mismatch')
    (img/name).write_text(patched)
(img/'verify_operation.py').write_bytes(files['verify_operation.py'])
compile(s,'reader.py','exec')
f=img/'Dockerfile'
s=one(f.read_text(),'COPY operations.py reader.py','COPY operations.py reader.py probe.py verify_operation.py hold.py')
s=one(s,'chmod 0444 /opt/trg31/operations.py','chmod 0444 /opt/trg31/hold.py /opt/trg31/probe.py /opt/trg31/verify_operation.py /opt/trg31/operations.py')
f.write_text(one(s,'import operations;','import operations,probe,verify_operation;verify_operation.run();'))
