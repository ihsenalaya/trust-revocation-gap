from pathlib import Path
src=Path(__file__).resolve().parent
prior=src.parent/'revoke32'

def replace(s,x,y):
    if s.count(x)!=1: raise ValueError(x)
    return s.replace(x,y)

s=(prior/'exercise.go').read_text()
s=replace(s,'case "agent":','case "inspect": inspectRV()\ncase "agent":')
s=replace(s,'b := expectedBinding()', 'b := expectedBinding()')
s=replace(s,'cycle(0)\n\tcheckRV(current.Grant == 1)','''if env("FAMILY")=="integrated"{
 cycle=nativeReader(a,c,cfg,cg,pod,cid,q,&current,counts)
 }
 cycle(0)
 checkRV(current.Grant==1)''')
s=replace(s,'for current.Generation == 1 && mono() < end','for current.Grant == 1 && mono() < end')
s=replace(s,'current.Generation == 2 && current.Grant == 0','current.Generation >= 2 && current.Grant == 0')
s=replace(s,'if errors.Is(e, unix.ENOENT) {','if errors.Is(e, unix.ENOENT) {')
s=replace(s,'if e != nil {\n\t\t\t\t\tbreak','if e != nil {\n\t\t\t\t\ttrace("lookup_error",map[string]any{"error":e.Error()})\n\t\t\t\t\tbreak')
Path("exercise.go").write_text(s)
s=(prior/'publish.go').read_text()
s=replace(s,'"time"', '"time"\n "strconv"')
s=replace(s,'target := time.Now().Truncate(time.Second).Add(6 * time.Second)','''phase,e:=strconv.Atoi(env("PHASE"));must(e)
 lead,e:=strconv.Atoi(env("LEAD"));must(e)
 checkRV(phase>=0 && phase<=900 && lead>=10 && lead<=240)
 target := time.Now().Truncate(time.Second).Add(6*time.Second+time.Duration(phase)*time.Millisecond)''')
s=replace(s,'scheduled - 3125000000','scheduled - uint64(3000+lead)*1000000')
Path("publish.go").write_text(s)
