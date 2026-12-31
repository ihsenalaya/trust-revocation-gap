import sys,pathlib,subprocess
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parent))
import close_live as c
for n,g in ((11,296),(12,65)):
    a=c.tag(n)
    q=c.helper(n,g,'example.azurecr.io/trg/test@sha256:'+'1'*64)
    files=q.retained(a)
    for k in ('close.sh','close-snapshot.sh'):
        files[k]=q.native(pathlib.Path(sys.argv[1])/(a+'-run'),k,a)
    for k,b in files.items():
        if k.endswith('.sh'):
            assert a in b.decode() and 'live120' in b.decode()
            assert c.scope(n) in b.decode()
            assert c.tag(21-n) in b.decode()
            assert str(g) in b.decode()
            subprocess.run(['bash','-n'],input=b,check=True)
    print(n, 'OK')
