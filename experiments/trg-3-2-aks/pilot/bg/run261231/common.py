"""Appels kubectl directs depuis la VM de contrôle. Aucun orchestrateur."""
import json
import subprocess
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[4]
LAB, SYS = "trg31-bg", "trg31-bg-system"
TARGET, RUN = "trg31.io/target", "trg31.io/run"


def k(*args, obj=None, data=None, timeout=60, check=True):
    body = json.dumps(obj).encode() if obj is not None else data
    p = subprocess.run(["kubectl", "--request-timeout=%ds" % timeout, *args], input=body,
                       capture_output=True, timeout=timeout + 15)
    if check and p.returncode:
        raise RuntimeError("kubectl %s: %s" % (" ".join(args[:4]), p.stderr.decode()[-600:]))
    return p.stdout.decode()


def get(*args):
    return json.loads(k("get", *args, "-o", "json"))


def apply(items):
    if items:
        k("create", "-f", "-", obj={"apiVersion": "v1", "kind": "List", "items": items})


def nodes():
    """Les deux nœuds jetables. A porte Blue et tous les instruments de mesure."""
    names = sorted(n["metadata"]["name"] for n in get("nodes")["items"])
    assert len(names) == 2, names
    return names


def wait(predicate, seconds, what, every=0.5):
    end = time.monotonic() + seconds
    while True:
        value = predicate()
        if value:
            return value
        if time.monotonic() > end:
            raise TimeoutError(what)
        time.sleep(every)


def namespace(name, run=None):
    meta = {"name": name}
    if run:
        meta["labels"] = {RUN: run}
    k("create", "-f", "-", obj={"apiVersion": "v1", "kind": "Namespace", "metadata": meta})


def drop_namespaces(*names):
    for name in names:
        k("delete", "namespace", name, "--ignore-not-found", "--wait=true", timeout=300)
