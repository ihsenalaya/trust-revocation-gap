"""Sonde AKS isolée. Envoyer exclusivement aux pairs qualifiés et à l'API privée."""
import http.client
import json
import os
from pathlib import Path
import secrets
import socket
import ssl
import sys
import threading
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
import bounds as b

TOKEN = Path("/api/token")
CA = Path("/api/ca.crt")
CODE = Path(__file__).resolve().parent
PORT = 18443


def digest_files(folder, names):
    return b.sha(b.pack({s: b.sha((folder/s).read_bytes()) for s in names}))


def context(role):
    cfg = b.inventory(json.loads(Path("/config/inventory.json").read_bytes()))
    b.need(b.sha(b.pack(cfg)) == os.environ["TRG_INVENTORY_SHA256"] and
           cfg["code_sha256"] == digest_files(CODE, ("bounds.py","probe.py","seal.py")), "configuration")
    keys = {k: (Path("/key")/k).read_bytes() for k in key_names(role)}
    b.need(all(len(k) == 32 and k != bytes(32) for k in keys.values()) and
           len(set(keys.values())) == 2, "key")
    return cfg, keys


def key_names(role):
    return ["proof-a","proof-b"] if role == "seal" else ["challenge","proof-"+role]


class API:
    def __init__(self, cfg):
        b.need(b.sha(CA.read_bytes()) == cfg["ca_sha256"] and
               os.environ["KUBERNETES_SERVICE_HOST"] == cfg["api_service"], "api_pin")
        self.ctx = ssl.create_default_context(cafile=str(CA))
        self.host = cfg["api_service"]

    def call(self, path, patch=None):
        token = TOKEN.read_text().strip()
        b.need(token and not any(i.isspace() for i in token), "token")
        h = {"Authorization":"Bearer "+token, "Accept":"application/json"}
        conn = http.client.HTTPSConnection(self.host, 443, timeout=3, context=self.ctx)
        if patch is not None:
            h["Content-Type"] = "application/json-patch+json"
        try:
            conn.request("GET" if patch is None else "PATCH", "/api/v1/"+path,
                         headers=h, body=None if patch is None else b.pack(patch))
            resp = conn.getresponse()
            raw = resp.read(1048577)
            b.need(resp.status == 200 and len(raw) <= 1048576, "api_reply")
            return json.loads(raw)
        finally:
            conn.close()

    def identity(self, cfg):
        for ns, key in [(b.NS,"namespace_uid_sha256"),("kube-system","kube_system_uid_sha256")]:
            obj = self.call("namespaces/"+ns)
            b.need(obj["metadata"]["name"] == ns and obj["status"]["phase"] == "Active"
                   and b.sha(obj["metadata"]["uid"].encode()) == cfg[key], "namespace_uid")

    def publish(self, name, envelope):
        body = b.pack(envelope).decode("ascii")
        b.need(len(body) < 700000, "report_size")
        path = "namespaces/"+b.NS+"/configmaps/"+name
        cm = self.call(path)
        patch = [dict(op="test",path="/metadata/resourceVersion",value=cm["metadata"]["resourceVersion"]),
                 dict(op="test",path="/data/state",value="empty"),
                 dict(op="replace",path="/data",value={"state":"sealed","record.json":body}),
                 dict(op="add",path="/immutable",value=True)]
        saved = self.call(path, patch)
        b.need(saved["immutable"] is True and saved["data"]["record.json"] == body, "report_commit")


def kernel(expected):
    boot = b.sha(Path("/proc/sys/kernel/random/boot_id").read_text().strip().encode())
    b.need(boot == expected["boot"] and os.uname().release == expected["kernel"], "boot")
    group = Path("/sys/fs/cgroup")
    lines = Path("/proc/self/cgroup").read_text().splitlines()
    controllers = sorted((group/"cgroup.controllers").read_text().split())
    b.need(len(lines) == 1 and lines[0].startswith("0::") and
           all((group/file).is_file() for file in ("memory.current","pids.current","cpu.stat")) and
           set(controllers) >= {"memory","cpu","pids"}, "cgroup_v2")
    offsets = {s.split()[0]: tuple(int(n) for n in s.split()[1:]) for s in
               Path("/proc/self/timens_offsets").read_text().splitlines()}
    b.need(offsets["monotonic"] == (0,0), "timens")
    path = Path("/sys/kernel/btf/vmlinux")
    size = path.stat().st_size
    b.need(24 < size <= 64 << 20, "btf_size")
    digest = b.hashlib.sha256()
    read = 0
    with path.open("rb") as f:
        header = f.read(24)
        b.btf(header, size)
        digest.update(header)
        read += len(header)
        while chunk := f.read(65536):
            read += len(chunk)
            b.need(read <= size, "btf_read")
            digest.update(chunk)
    b.need(size == read, "btf_read")
    return dict(boot=boot, controllers=controllers, v2=True, timens_offset_ns=0,
                btf_header=header.hex(), btf_size=size, btf_sha256=digest.hexdigest())


def alarm(record, exc):
    code = str(exc) if isinstance(exc, b.Reject) else "instrument"
    if code not in record["errors"]:
        record["errors"].append(code)


def poll(api, expected, report):
    start = time.monotonic_ns()
    sample = b.node_status(api.call("nodes/"+expected["name"]), expected)
    psi = {}
    for component in ("cpu", "memory", "io"):
        line = Path("/proc/pressure",component).read_text().splitlines()[0]
        b.need(line.startswith("some "), "psi_source")
        psi[component] = int(line.split("total=")[1])
    sample.update(start_ns=start, end_ns=time.monotonic_ns(), psi=psi)
    report["health"].append(sample)
    b.health(sample)


def monitor(api, expected, report, stop):
    while not stop.wait(10):
        try:
            poll(api, expected, report)
        except Exception as exc:
            alarm(report, exc)
            stop.set()


def exchange(sock, cfg, key, report, stop):
    role = report["role"]
    session = cfg["session"]
    peer = "b" if role == "a" else "a"
    inp = sock.makefile("rb")

    def send(seq, payload):
        item = [session,role,seq,payload]
        sock.sendall(b.pack(b.signed(key, item))+b"\n")

    def receive(seq):
        data = inp.readline(2049)
        b.need(data.endswith(b"\n") and len(data) <= 2048, "packet")
        obj = b.authentic(key,json.loads(data))
        b.need(obj[:3] == [session,peer,seq] and len(obj) == 4, "peer_sequence")
        return obj[3]

    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    sock.settimeout(4)
    try:
        # Deux nonces, une seule session, une seule tentative de mesure.
        if role == "a":
            left = secrets.token_hex(32)
            send(-1, left)
            right = receive(-1)
        else:
            left = receive(-1)
            right = secrets.token_hex(32)
            send(-1, right)
        report["connection"] = b.sha(b.pack([session,left,right]))
        channel_key = b.hmac.digest(key,b.pack(["measure",session,left,right]),"sha256")
        key = channel_key
        base = None
        for seq in range(b.N):
            b.need(not stop.is_set(), "interrupted")
            if role == "b":
                request = receive(seq)
            if seq and (role == "a" or seq == b.N-1):
                deadline = base+seq*b.STEP
                while (remaining := deadline-time.monotonic_ns()) > 0:
                    time.sleep(remaining/b.SECOND)
            first = b.stamp()
            if seq == 0:
                base = first[2]
            if role == "a":
                send(seq, first)
                request = receive(seq)
                last = b.stamp()
            else:
                last = b.stamp()
                send(seq, [first,last])
            report["frames"].append(dict(seq=seq, first=first, last=last, peer=request))
    finally:
        inp.close()


def connect(cfg, role):
    service = b.evidence_name(cfg)+"-b."+b.NS+".svc.cluster.local."
    if role == "b":
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
            listener.bind((os.environ["POD_IP"], PORT))
            listener.listen(1)
            listener.settimeout(90)
            return listener.accept()[0]
    # La connexion précède la fenêtre. Aucune reconnexion après son établissement.
    until = time.monotonic()+80
    while time.monotonic() < until:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(2)
        try:
            addr = socket.gethostbyname(service)
            b.need(b.ipaddress.IPv4Address(addr) in b.ipaddress.IPv4Network("10.186.0.0/22"), "service_ip")
            sock.connect((addr, PORT))
            return sock
        except OSError:
            sock.close()
            time.sleep(1)
    raise b.Reject("peer_unavailable")


def main(role):
    b.need(role in ("a","b"), "role")
    cfg, keys = context(role)
    expected = cfg["nodes"][role]
    api = API(cfg)
    report = dict(role=role, complete=False, inventory_sha256=b.sha(b.pack(cfg)),
                  pod_uid_sha256=b.sha(os.environ["POD_UID"].encode()), health=[], frames=[], errors=[])
    try:
        b.need(cfg["opens_ns"] <= time.time_ns() <= cfg["expires_ns"]-120*b.SECOND, "window")
        b.need(os.environ["NODE_NAME"] == expected["name"], "placement")
        api.identity(cfg)
        report["system"] = kernel(expected)
        with connect(cfg, role) as sock:
            poll(api, expected, report)
            stop = threading.Event()
            worker = threading.Thread(target=monitor,args=(api,expected,report,stop),daemon=True)
            worker.start()
            try:
                exchange(sock, cfg, keys["challenge"], report, stop)
            finally:
                stop.set()
                worker.join(6)
                b.need(not worker.is_alive(), "monitor")
        poll(api, expected, report)
        api.identity(cfg)
        b.need(kernel(expected) == report["system"], "kernel_drift")
        report["complete"] = True
        b.local_bounds(cfg, report, role)
    except Exception as exc:
        alarm(report, exc)
    api.publish(b.evidence_name(cfg)+"-"+role, b.signed(keys["proof-"+role], report))
    b.need(not report["errors"], "recorded_refusal")


if __name__ == "__main__":
    try:
        main(sys.argv[1])
        print("NODE_RECORDED")
    except Exception:
        sys.exit("NODE_REFUS")
