"""Only the probe changes versus C18. Produce a small ACR build context."""
import hashlib,sys
from pathlib import Path
D=Path(__file__).resolve().parent
sys.path[:0]=[str(D),str(D.parents[1]/'mixed16/app')]
import context16,transport,live
def files():
    base=context16.files()
    result={k:v for k,v in base.items() if k!='Dockerfile'}
    docker=base['Dockerfile'].decode()
    for path,fn in [('probe.py',transport.apply),('operations.py',live.apply)]:
        previous=result[path]
        result[path]=fn(previous.decode()).encode()
        compile(result[path],path,'exec')
        docker=context16.one(docker,hashlib.sha256(previous).hexdigest(),
                             hashlib.sha256(result[path]).hexdigest())
    result['Dockerfile']=docker.encode()
    return result
if __name__=='__main__':
    out=Path(sys.argv[1])
    data=files()
    out.mkdir(mode=0o700,parents=False,exist_ok=False)
    for name,value in data.items():
        (out/name).write_bytes(value)
        print(hashlib.sha256(value).hexdigest(),name)
