# SPDX-License-Identifier: Apache-2.0
"""Sonde sans API, sans jeton et sans client réseau. Exécutée depuis l'image du tampon."""
import hashlib
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import time

sys.path[:0]=["/opt/trg/storage","/opt/trg/bufferimage"]
import monitor as mon
import qualify
import pod
from safety import GIB


def insist(condition):
    if not condition:
        raise ValueError("unverified")


def emit(row):
    print(json.dumps(row,sort_keys=True,separators=(",",":"),allow_nan=False),flush=True)


def save(path,data):
    with path.open("xb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    descriptor=os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def sample(phase,size):
    space=mon.usage()
    insist(not mon.threshold(space,60) and 9*size*GIB<=10*space["total"]<=10*size*GIB)
    path=qualify.LOG/(phase+".probe")
    challenge=secrets.token_bytes(65536)
    tick=time.monotonic_ns()
    save(path,challenge)
    insist(path.read_bytes()==challenge)
    elapsed=time.monotonic_ns()-tick
    boot=hashlib.sha256(Path("/proc/sys/kernel/random/boot_id").read_bytes()).hexdigest()
    result=dict(phase=phase,boot=boot,mono=time.monotonic_ns(),observed_utc_ns=time.time_ns(),
                io_ns=elapsed,write_read_bytes=len(challenge),pod_uid_sha256=hashlib.sha256(
                os.environ["POD_UID"].encode()).hexdigest(),**space)
    insist(mon.usage()["total"]==space["total"])
    save(qualify.LOG/(phase+".json"),json.dumps(result,sort_keys=True).encode())
    return result


def perform():
    os.umask(0o077)
    cfg=pod.values(os.environ)
    insist(os.environ["TRG_GIT_SHA"]==cfg["TRG_COMMIT"] and os.environ["POD_NAME"]==pod.NAME
           and os.environ["TRG_CLAIM"]==pod.PVC and os.environ["POD_NAMESPACE"]=="trg-aks-system")
    insist(os.getuid()==10001 and not mon.SA.exists() and not os.getenv("AZURE_FEDERATED_TOKEN_FILE"))
    insist(mon.ROOT.is_mount() and not mon.ROOT.is_symlink() and mon.ROOT.stat().st_dev!=Path("/").stat().st_dev)
    insist({x.name for x in mon.ROOT.iterdir()}<={"lost+found"})
    qualify.LOG.mkdir(mode=0o700)
    before=sample("before",128)
    before["projection_bps"]=qualify.projection(
        {k:before[k] for k in ("total","used","inodes","used_inodes")},
        int(cfg["TRG_LARGEST_BYTES"]),int(cfg["TRG_PEAK_BPS"]))
    emit(before)
    stop=time.monotonic()+540
    count=0
    while time.monotonic()<stop:
        time.sleep(5)
        count+=1
        if mon.usage()["total"]*10>=9*256*GIB:
            break
    else:
        raise TimeoutError()
    after=sample("after",256)
    insist(after["boot"]==before["boot"] and after["mono"]>before["mono"])
    emit(after)
    # Exercice logiciel de pression à 85 % dans un sous-répertoire neuf.
    healthy=dict(after,claim=pod.PVC,hold_next=False)
    pressure=qualify.stop_challenge(qualify.STOP,healthy)
    check=subprocess.run([sys.executable,"-I","-B","-S",qualify.__file__,"read-stop"],
                         stdin=subprocess.DEVNULL,capture_output=True,timeout=10)
    insist(check.returncode==0 and check.stdout==b"persisted\n")
    emit(dict(phase="terminal",pressure=pressure,polls=count,reader_process=True,end_utc_ns=time.time_ns()))


if __name__=="__main__":
    try:
        perform()
    except Exception:
        emit(dict(phase="refused"))
        raise SystemExit(1)
