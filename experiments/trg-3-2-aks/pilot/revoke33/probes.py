"""Withdrawal-only TCP probes with auxiliary 20 ms echo. All public timestamps use CLOCK_MONOTONIC, ns."""
import hashlib
import hmac
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import sys
import threading
import time
import uuid

NS, STEP, TIMEOUT = 10**9, 250_000_000, 180_000_000
FAST_PAIRS = ('ct', 'tw', 'cw')
FAST_STEP, FAST_COUNT = 20_000_000, 350
COUNT, TAIL = 28, 600_000_000
ROLES = ('client', 'target', 'witness')
PAIRS = ('ct', 'tw', 'cw', 'wc')
PRIVATE = tuple(map(ipaddress.ip_network, ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16')))
clock = time.monotonic_ns
output = threading.Lock()


def require(ok):
    if not ok:
        raise ValueError('invalid input or measurement')


def encode(obj):
    return json.dumps(obj, separators=(',', ':'), allow_nan=False).encode()


def log(k, **fields):
    with output:
        print(encode(dict(k=k, **fields)).decode(), flush=True)


def unique(items):
    result = dict(items)
    require(len(items) == len(result))
    return result


def limit(sock, deadline):
    remain = deadline - clock()
    if remain <= 0:
        raise TimeoutError
    sock.settimeout(remain / NS)


def frame(sock, deadline, buf, size=512):
    while True:
        i = buf.find(b'\n')
        if i >= 0:
            require(i < size)
            data = bytes(buf[:i])
            del buf[:i+1]
            return json.loads(data, object_pairs_hook=unique), clock()
        require(len(buf) < size)
        limit(sock, deadline)
        chunk = sock.recv(size)
        if not chunk:
            raise ConnectionResetError
        buf.extend(chunk)


def listener(ip, port):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind((ip, port))
    s.listen(16)
    return s


def identity():
    require(Path('/proc/sys/kernel/random/boot_id').read_text().strip() == os.environ['BOOT'])
    offsets = Path('/proc/self/timens_offsets').read_text().splitlines()
    require({k: (int(s), int(ns)) for k, s, ns in map(str.split, offsets)} ==
            {'monotonic': (0, 0), 'boottime': (0, 0)})
    role, run, ip = (os.environ[k] for k in ('ROLE', 'RUN', 'IP'))
    require(role in ROLES and re.fullmatch(r'[A-Za-z0-9._-]{1,128}', run))
    local = ipaddress.IPv4Address(ip)
    net = ipaddress.ip_network(ip + '/24', strict=False)
    require(any(local in block for block in PRIVATE) and local not in (net.network_address, net.broadcast_address))
    require(re.fullmatch('[a-f0-9]{64}', os.environ['PLAN_SHA']))
    return role, run, ip, net


def validate(plan, role, run, ip, net, sender):
    require(set(plan) == {'run', 'at', 'ips', 'uids', 'challenge'} and plan['run'] == run)
    secret = plan['challenge'].encode('ascii')
    require(secret and hmac.compare_digest(hashlib.sha256(secret).hexdigest(), os.environ['PLAN_SHA']))
    ips, uids = plan['ips'], plan['uids']
    require(set(ips) == set(uids) == set(ROLES))
    require(ips[role] == ip and uids[role] == os.environ['POD'])
    require(len(set(ips.values())) == len(set(uids.values())) == 3)
    for r in ROLES:
        a = ipaddress.IPv4Address(ips[r])
        require(a in net and a not in (net.network_address, net.broadcast_address))
        require(str(a) == ips[r] and str(uuid.UUID(uids[r])) == uids[r])
    require(ipaddress.IPv4Address(sender) in net and sender not in ips.values())
    require(type(plan['at']) is int and 0 < plan['at'] - clock() <= 10 * NS)
    return secret


def accept_plan(port, role, run, ip, net):
    stop = clock() + 120 * NS
    while clock() < stop:
        limit(port, stop)
        conn, peer = port.accept()
        with conn:
            if ipaddress.IPv4Address(peer[0]) not in net:
                continue
            try:
                buf = bytearray()
                plan, _ = frame(conn, min(stop, clock()+NS), buf, 4096)
                require(not buf)
                key = validate(plan, role, run, ip, net, peer[0])
            except (ValueError, KeyError, TypeError, AttributeError, OSError):
                continue
            conn.sendall(b'OK\n')
            return plan, key
    raise TimeoutError


class Probe:
    def __init__(self, plan, key, role):
        self.role, self.key = role, key
        self.at = plan['at']
        self.stop = self.at + COUNT * STEP + TAIL
        self.ips = {k[0]: v for k, v in plan['ips'].items()}
        self.ip = self.ips[role[0]]
        self.context = encode([plan['run'], plan['at'], [plan['uids'][r] for r in ROLES]])
        self.errors = 0
        self.workers = []
        self.slots = threading.BoundedSemaphore(16)

    def packet(self, kind, f, i, w):
        body = [kind, f, i, w]
        tag = hmac.digest(self.key, self.context + encode(body), 'sha256').hex()
        return body + [tag]

    def error(self):
        with output:
            self.errors += 1

    def record_fast(self, f, side, port, c, data, error):
        # Absolute c/end; v elements are ns offsets from the corresponding slot.
        end = clock()
        for i in range(0, max(1, len(data)), 40):
            log('fast', f=f, d=side, p=port, c=c, end=end, error=error,
                i=i, n=len(data), v=data[i:i+40])

    def echo_fast(self, sock, addr, accepted, f, data, received, buf):
        results = []
        error = None
        try:
            while True:
                k = len(results)
                due = self.at + k * FAST_STEP
                w = data[3]
                require(k < FAST_COUNT and type(w) is int and due <= w <= received)
                require(hmac.compare_digest(encode(data), encode(self.packet('q', f, k, w))))
                row = [w-due, received-due, None]
                results.append(row)
                limit(sock, min(self.stop, received + TIMEOUT))
                sock.sendall(encode(self.packet('a', f, k, w)) + b'\n')
                row[2] = clock()-due
                data, received = frame(sock, self.stop, buf)
        except (ConnectionError, TimeoutError) as exc:
            if clock() < self.stop:
                error = type(exc).__name__
        except Exception as exc:
            error = type(exc).__name__
        finally:
            self.record_fast(f[:2], 'rx', addr[1], accepted, results, error)

    def ping_fast(self, pair):
        # One preconnected socket, no reconnect, one independent reader.
        # A missing echo does not hold up the next scheduled send.
        f = pair + '_fast'
        results = []
        errors = []
        port = connected = reader = None

        def receive():
            buf = bytearray()
            n = 0
            try:
                while clock() < self.stop:
                    data, received = frame(sock, self.stop, buf)
                    due = self.at + n * FAST_STEP
                    w = results[n][1] + due
                    require(hmac.compare_digest(encode(data), encode(self.packet('a', f, n, w))))
                    results[n][3] = received - due
                    n += 1
            except (ConnectionError, TimeoutError) as exc:
                if clock() < self.stop:
                    errors.append(type(exc).__name__)
            except Exception as exc:
                errors.append(type(exc).__name__)

        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                sock.bind((self.ip, 0))
                port = sock.getsockname()[1]
                time.sleep(max(0, self.at - 300_000_000 - clock()) / NS)
                limit(sock, self.at)
                sock.connect((self.ips[pair[1]], 18181))
                connected = clock()
                reader = threading.Thread(target=receive, daemon=True)
                reader.start()
                for k in range(FAST_COUNT):
                    due = self.at + k * FAST_STEP
                    time.sleep(max(0, due-clock()) / NS)
                    s = clock()
                    row = [s-due, None, None, None]
                    w = clock()
                    row[1] = w-due
                    results.append(row)
                    sock.sendall(encode(self.packet('q', f, k, w)) + b'\n')
                    row[2] = clock()-due
                reader.join(max(0, self.stop + 50_000_000 - clock())/NS)
                if reader.is_alive():
                    errors.append('reader_stuck')
        except Exception as exc:
            errors.append(type(exc).__name__)
        finally:
            self.record_fast(pair, 'tx', port, connected, results,
                             errors[0] if errors else None)

    def serve(self, sock, addr, accepted):
        try:
            src, = [k for k, ip in self.ips.items() if ip == addr[0]]
            buf = bytearray()
            stream = None
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            while clock() < self.stop:
                data, received = frame(sock, self.stop, buf)
                _, f, i, w, _ = data
                if stream is None and f == src + self.role[0] + '_fast' and f[:2] in FAST_PAIRS:
                    return self.echo_fast(sock, addr, accepted, f, data, received, buf)
                require(type(i) is int and 0 <= i < COUNT and type(w) is int)
                require(f in [src + self.role[0] + '_' + mode for mode in ('new', 'keep')])
                require(stream in (None, f) and self.at <= w <= received)
                require(hmac.compare_digest(encode(data), encode(self.packet('q', f, i, w))))
                stream = f
                done = None
                try:
                    limit(sock, min(self.stop, received + TIMEOUT))
                    sock.sendall(encode(self.packet('a', f, i, w)) + b'\n')
                    done = clock()
                finally:
                    log('rx', f=f, i=i, p=addr[1], c=accepted, w=w, r=received, e=done)
                if f.endswith('_new'):
                    break
        except (ConnectionError, TimeoutError):
            pass
        except Exception:
            self.error()
        finally:
            sock.close()
            self.slots.release()

    def listen(self, port):
        try:
            while clock() < self.stop:
                limit(port, self.stop)
                s, addr = port.accept()
                accepted = clock()
                if addr[0] not in self.ips.values() or not self.slots.acquire(False):
                    s.close()
                    self.error()
                    continue
                t = threading.Thread(target=self.serve, args=(s, addr, accepted), daemon=True)
                self.workers.append(t)
                t.start()
        except TimeoutError:
            pass
        except Exception:
            self.error()

    def transmit(self, f):
        keep = f.endswith('_keep')
        sock = connected = port = None
        buf, pending = bytearray(), {}
        dead = False

        def response(deadline, current):
            data, arrived = frame(sock, deadline, buf)
            _, name, j, w, _ = data
            require(name == f and type(j) is int and j in pending and pending[j] == w)
            require(hmac.compare_digest(encode(data), encode(self.packet('a', f, j, w))))
            del pending[j]
            if j == current:
                return arrived
            log('late', f=f, i=j, p=port, r=arrived)

        try:
            for i in range(COUNT):
                due = self.at + i * STEP
                time.sleep(max(0, due - clock()) / NS)
                start = clock()
                deadline = start + TIMEOUT
                stage, status = 'closed', 'closed'
                w = after = reply = None
                if not keep:
                    connected = port = None
                try:
                    if dead:
                        continue
                    if sock is None:
                        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                        sock.bind((self.ip, 0))
                        port = sock.getsockname()[1]
                        limit(sock, deadline)
                        stage = 'connect'
                        sock.connect((self.ips[f[1]], 18181))
                        connected = clock()
                    stage = 'send'
                    limit(sock, deadline)
                    w = clock()
                    sock.sendall(encode(self.packet('q', f, i, w)) + b'\n')
                    after = clock()
                    stage = 'response'
                    pending[i] = w
                    while reply is None:
                        reply = response(deadline, i)
                    status = 'ok' if reply < deadline else 'timeout'
                except TimeoutError:
                    status = 'timeout'
                    if stage == 'closed':
                        self.error()
                except ConnectionRefusedError:
                    status = 'refused'
                except (ConnectionResetError, BrokenPipeError):
                    status = 'reset'
                except OSError:
                    self.error()
                    status = 'error'
                finally:
                    log('tx', f=f, i=i, s=start, e=clock(), p=port, c=connected,
                        w=w, a=after, r=reply, stage=stage, status=status)
                    if not keep and sock is not None:
                        sock.close()
                        sock = None
                        pending.clear()
                        buf.clear()
                    if keep and not (status == 'ok' or (status == 'timeout' and stage == 'response')):
                        dead = True
            if keep and not dead:
                while pending:
                    try:
                        response(self.stop, None)
                    except (TimeoutError, ConnectionError):
                        break
        except Exception:
            self.error()
        finally:
            if sock is not None:
                sock.close()

    def run(self, port, name):
        log('start', role=self.role, run=name, at=self.at, ns=clock())
        server = threading.Thread(target=self.listen, args=(port,), daemon=True)
        tx = [threading.Thread(target=self.transmit, args=(p+'_'+m,), daemon=True)
              for p in PAIRS if p[0] == self.role[0] for m in ('new', 'keep')]
        tx.extend(threading.Thread(target=self.ping_fast, args=(p,), daemon=True)
                  for p in FAST_PAIRS if p[0] == self.role[0])
        for thread in [server, *tx]:
            thread.start()
        if clock() >= self.at:
            self.error()
        time.sleep(max(0, self.stop - clock()) / NS)
        grace = clock() + 100_000_000
        for thread in [server, *tx, *self.workers]:
            thread.join(max(0, grace - clock()) / NS)
            if thread.is_alive():
                self.error()
        log('end', role=self.role, ns=clock(), errors=self.errors)
        return 2 if self.errors else 0


def main():
    role, run, ip, net = identity()
    with listener(ip, 18181) as port:
        with listener(ip, 18182) as control:
            plan, key = accept_plan(control, role, run, ip, net)
        rc = Probe(plan, key, role).run(port, run)
    if role == 'target':
        time.sleep(int(os.environ.get('HOLD_AFTER', '6')))
    return rc


if __name__ == '__main__':
    try:
        sys.exit(main())
    except Exception:
        log('invalid', ns=clock())
        sys.exit(2)
