"""Install the tiny file transport at the end of the pinned assembly, before Go tests."""
from pathlib import Path
import sys
HERE=Path(__file__).resolve().parent

def edit(path,*pairs):
    text=path.read_text()
    for before,after in pairs:
        if text.count(before)!=1: raise ValueError('drift: '+before[:60])
        text=text.replace(before,after)
    path.write_text(text)


def guard():
    if not Path('.private-stage').is_file():raise ValueError('staging only')
    dst=Path('cmd/trg32')
    edit(dst/'guard.go',('type guard struct {','type guard struct {\n agentPublic string'),
        ('g := &guard{hostA:', 'g := &guard{agentPublic:os.Getenv("TRG32_AGENT_PUBLIC"),hostA:'),
        ('func (g *guard) checkPod(s v.PodSpec)','func (g *guard) checkBase(s v.PodSpec)'))
    edit(dst/'guard_test.go',('f.p = &v.Pod{ObjectMeta:', '''
    if mode=="C" {
        f.g.agentPublic="AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI="
        dir:=v.HostPathDirectoryOrCreate
        s.Volumes=append(s.Volumes,v.Volume{Name:"auth",VolumeSource:v.VolumeSource{HostPath:&v.HostPathVolumeSource{Path:f.g.gateSource+"-auth",Type:&dir}}})
        s.Containers[0].VolumeMounts=append(s.Containers[0].VolumeMounts,v.VolumeMount{Name:"auth",MountPath:"/app-auth",ReadOnly:true})
        s.Containers[0].Env=append(s.Containers[0].Env,v.EnvVar{Name:"TRG32_AGENT_PUBLIC",Value:f.g.agentPublic})
    }
    f.p = &v.Pod{ObjectMeta:'''))
    return dst


def agent():
    if not Path('guard.c').is_file():raise ValueError('staging only')
    edit(Path('agent32.go'),('return s.proof.store.Put(event, os.Stdout)',
          'return s.proof.store.Put(event, io.MultiWriter(os.Stdout, permitWriter{}))'))
    edit(Path('main.go'),('case len(args) == 3 && args[0] == "retire":',
      '''case len(args)==3 && args[0]=="clear-permit":
        ctx, cancel:=context.WithTimeout(context.Background(),5*time.Second)
        defer cancel()
        return s.clearPermit(ctx,args[1],args[2])
    case len(args) == 3 && args[0] == "retire":'''))
    return Path('.')


if __name__=='__main__':
    role=sys.argv[1]
    d={'agent':agent,'control':guard}[role]()
    for ext in ('.go','_test.go'):
        filename='permit_'+('agent' if role=='agent' else 'guard')+ext
        with (d/filename).open('xb') as f:f.write((HERE/filename).read_bytes())

