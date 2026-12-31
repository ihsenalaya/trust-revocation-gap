"""Apply a minimal second overlay in the disposable C21 Go module."""
from pathlib import Path
src=Path(__file__).resolve().parent

def edit(name,*patches):
    f=Path(name)
    text=f.read_bytes().decode()
    for a,b in patches:
        if text.count(a)!=1:raise ValueError(name+': '+a[:42])
        text=text.replace(a,b)
    f.write_bytes(text.encode())

if __name__=='__main__':
    if not Path('wake.go').is_file():raise ValueError('not C21')
    edit('main.go',
         ('type service struct {','type service struct {\n publication23 publication23'),
         ('current, upper, e := q.replace(next)', '''// No lock wait on withdrawal. Revoke the old file before changing the map.
 if next.Grant!=0 {
  if s.publication23.begin(permitDir)!=nil {return s.stopGrant(q,old)}
  defer s.publication23.release()
  now:=bootTime()
  if len(grantCtx)!=1 || grantCtx[0].Err()!=nil || now==0 || now>=next.Deadline || time.Now().UnixNano()>=int64(next.Expires) {return s.stopGrant(q,old)}
 }
 s.publication23.forget()
 current, upper, e := q.replace(next)'''),
         ('func (s *service) apply(q *pins, old, next lease, reason string) error {',
          'func (s *service) apply(q *pins, old, next lease, reason string, grantCtx ...context.Context) error {'),
         ('s.apply(q, old, next, "trusted")','s.apply(q, old, next, "trusted", ctx)'))
    edit('agent32.go',
         ('io.MultiWriter(os.Stdout, permitWriter{})','io.MultiWriter(os.Stdout, &s.publication23)'),
         ('func (s *service) stopGrant(q *pins, l lease) error {',
          'func (s *service) stopGrant(q *pins, l lease) error {\n s.publication23.forget()'),
         ('func (s *service) emergencyClose() {','func (s *service) emergencyClose() {\n s.publication23.forget()'))
    edit('permit_agent.go',
         ('func writePermit(root string, b []byte) error {','''func writePermit(root string,b []byte)error{
    var p publication23
    defer p.forget()
    return write23(root,b,&p)
 }
 func write23(root string,b []byte,p *publication23)error{'''),
         ('dir, err := os.Open(root)\n\tif err != nil {\n\t\treturn err\n\t}\n\tdefer dir.Close()',
          '''dir:=p.held
 if dir==nil {
    if e:=p.begin(root);e!=nil{return e}
    defer p.release()
    dir=p.held
 }'''),
         ('defer os.Remove(f.Name())','defer os.Remove(f.Name())\n defer func(){if p.live!=f{f.Close()}}()'),
         ('if err = f.Close(); e == nil {\n\t\te = err\n\t}', 'if e==nil {e=f.Sync()}'),
         ('return dir.Sync()','if e=dir.Sync();e!=nil{return e}\n return p.publish(f)'))
    for k in ('publication23.go','publication23_test.go'):
        with Path(k).open('xb') as f:f.write((src/k).read_bytes())
