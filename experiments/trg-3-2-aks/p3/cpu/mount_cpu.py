"""Apply only an operator runtime profile and a disjoint archive scope."""
from hashlib import sha256
from pathlib import Path

PINS={
    "wave.py":"809df861cd2ed1057c016a1f1cd41638030a098ba1fd951be9ecb00f9b3b4b29",
    "evaluate.py":"b5fb76619961200b8f1a65c5c8ee91c7e76844234ee835e4e087345e33858225",
    "dual.py":"6a8928191bab52741d8906ddf5a659d49daae544aad3f52ef7b20f275d5afffb",
    "retry_mount.py":"ce2efde7268e17f4b7db01d54584dc45dbf5548e15bf040c1dae90bebb0332c7",
}
OPERATOR="4ec8443d7666ed3b0df0b0c38236fa6a0e0b310f852a24a2ef6a9016b2b6286b"


def edit(text,before,after,n=1):
    if text.count(before)!=n: raise ValueError("unexpected parent source")
    return text.replace(before,after)


def derive(name,payload):
    if sha256(payload).hexdigest()!=PINS[name]:
        raise ValueError("wrong input "+name)
    body=payload.decode()
    if name=="wave.py":
        body=edit(body,"d32p3r","d32p3cpu",6)
        body=edit(body,'"retry_mount.py","reference/p3v2/audit.py"','"retry_mount.py","mount_cpu.py","reference/p3v2/audit.py"')
        body=edit(body,'        env.update(TRG_NAMESPACE=NS,',
           '        env.update(GOGC="250",GOMEMLIMIT="200MiB",GOMAXPROCS="1")\n        env.update(TRG_NAMESPACE=NS,')
        body=edit(body,'print("P3_32R_PROFILE",2','print("P3_32CPU_PROFILE",2')
    elif name=="dual.py":
        body=edit(body,'"d32p3r/"','"d32p3cpu/"')
    compile(body,name,"exec")
    return body.encode()


if __name__=="__main__":
    if sha256(Path("/trg-p3").read_bytes()).hexdigest()!=OPERATOR:
        raise ValueError("operator")
    for name in PINS:
        p=Path("/p5")/name
        body=derive(name,p.read_bytes())
        if name in ("wave.py","dual.py"):
            p.write_bytes(body)
        print("P3_CPU",name,sha256(body).hexdigest())
