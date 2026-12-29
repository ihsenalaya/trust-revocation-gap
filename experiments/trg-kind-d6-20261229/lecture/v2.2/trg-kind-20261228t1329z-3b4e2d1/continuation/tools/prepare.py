from pathlib import Path
import json,difflib,subprocess,os
root=Path(__file__).resolve().parents[1]
os.chdir(root)
pairs={'work/operator/internal/trust/appraisal_test.go':[('eventOffsetSec%uint16(tau.Seconds())','uint32(eventOffsetSec)%uint32(tau.Seconds())')], 'work/operator/cmd/main.go':[('"flag"','"flag"\n\t"sigs.k8s.io/controller-runtime/pkg/cache"'),('Scheme: scheme,\n\t\tMetrics:', 'Scheme: scheme,\n\t\tCache: cache.Options{DefaultNamespaces: map[string]cache.Config{os.Getenv("TRG_NAMESPACE"): {}}},\n\t\tMetrics:'),('func main() {','func main() {\n\tif os.Getenv("TRG_NAMESPACE") == "" { panic("TRG_NAMESPACE required") }')]}
overlay={}
for path,changes in pairs.items():
    orig=Path(path).read_text()
    s=orig
    for old,new in changes:
        assert s.count(old)==1
        s=s.replace(old,new)
    if path.endswith('/cmd/main.go'):
        s=s.replace('"crypto/tls"','"crypto/tls"\n "net/http"\n "encoding/json"\n "time"\n "sync/atomic"\n "k8s.io/client-go/rest"').replace('ctrl.NewManager(ctrl.GetConfigOrDie(),','ctrl.NewManager(scopedConfig(),')
        s+=Path('tools/transport.txt').read_text()
        s=subprocess.check_output(['gofmt'],input=s,text=True)
    dest=root/'tools'/Path(path).name
    dest.write_text(s)
    (root/'diff'/(dest.name+'.patch')).write_text(''.join(difflib.unified_diff(orig.splitlines(True),s.splitlines(True),fromfile='a/'+path,tofile='b/'+path)))
    overlay[str(root/path)]=str(dest)
Path('tools/overlay.json').write_text(json.dumps({'Replace':overlay},indent=2))
