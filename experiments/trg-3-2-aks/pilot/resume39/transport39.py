"""Projection of the pinned 383 probe. Only ct_keep and ct_fast use two lanes."""
import hashlib

PIN = "4e65fcd9d6bccfe7a1cd2c7df6c63776a9bd1d884476ca9a29519046c07b2a09"

TRANSPORT = r'''
import fcntl
import struct
import termios


def record39(side, lane, port, connected, records, error):
    end = clock()
    for i in range(0, max(1, len(records)), 40):
        log('fast39', f='ct', d=side, lane=lane, p=port, c=connected,
            end=end, error=error, i=i, n=len(records), v=records[i:i+40])


def echo39(peer, sock, addr, accepted, data, received, buf):
    rows = []
    error = None
    lane = data[2]
    try:
        require(type(lane) is int and lane in (0, 1))
        while True:
            i, w = data[2:4]
            require(type(i) is int and 0 <= i < FAST_COUNT and
                    (not rows or rows[-1][0] < i))
            due = peer.at + i * FAST_STEP
            require(type(w) is int and due <= w <= received)
            require(hmac.compare_digest(encode(data), encode(peer.packet('q', 'ct_fast', i, w))))
            row = [i, w-due, received-due, None]
            rows.append(row)
            limit(sock, min(peer.stop, received + TIMEOUT))
            sock.sendall(encode(peer.packet('a', 'ct_fast', i, w)) + b'\n')
            row[3] = clock()-due
            data, received = frame(sock, peer.stop, buf)
    except (ConnectionError, TimeoutError) as exc:
        if clock() < peer.stop:
            error = type(exc).__name__
    except Exception as exc:
        error = type(exc).__name__
    finally:
        record39('rx', lane, addr[1], accepted, rows, error)


def tcp39(sock):
    # Same Linux UAPI fields as recover19/app/transport.py:primary_tcp.
    raw = sock.getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, 148)
    require(len(raw) == 148 and raw[0] == 1)  # TCP_ESTABLISHED
    def u32(offset):
        return struct.unpack_from('=I', raw, offset)[0]
    outq, = struct.unpack('=i', fcntl.ioctl(sock, termios.TIOCOUTQ, bytes(4)))
    require(outq >= 0)
    return [outq, u32(24), u32(144), u32(100), raw[4], u32(8)]


class Dual39:
    """One offer per slot. The indication changes routing only, never permissions."""
    def __init__(self, peer, flow):
        require(peer.role == 'client' and flow in ('ct_keep', 'ct_fast'))
        self.peer = peer
        self.flow = flow
        self.fast = flow == 'ct_fast'
        self.step = FAST_STEP if self.fast else STEP
        self.total = FAST_COUNT if self.fast else COUNT
        self.routes = []
        self.cv = threading.Condition()
        self.seen = self.reserve = False
        self.sockets = [None, None]
        self.readers = [None, None]
        self.connected = [None, None]
        self.ports = [None, None]
        self.rows = [[], []]
        self.cursor = [0, 0]
        self.errors = []

    def open(self, lane, deadline):
        require(self.sockets[lane] is None)
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sockets[lane] = sock
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        sock.bind((self.peer.ip, 0))
        self.ports[lane] = sock.getsockname()[1]
        limit(sock, deadline)
        sock.connect((self.peer.ips['t'], 18181))
        self.connected[lane] = clock()
        thin38(sock)
        reader = threading.Thread(target=self.receive, args=(lane,), daemon=True)
        reader.start()
        self.readers[lane] = reader

    def receive(self, lane):
        buf = bytearray()
        try:
            # Separate Python timeout state, same connected TCP socket.
            with self.sockets[lane].dup() as reader:
                while clock() < self.peer.stop:
                    data, _ = frame(reader, self.peer.stop, buf)
                    with self.cv:
                        arrived = clock()
                        x = self.rows[lane][self.cursor[lane]]
                        require(hmac.compare_digest(encode(data), encode(
                            self.peer.packet('a', self.flow, x['i'], x['w']))))
                        self.cursor[lane] += 1
                        x['r'] = arrived
                        if x.get('timed_out'):
                            log('late', f=self.flow, i=x['i'], p=self.ports[lane], r=arrived)
                        self.cv.notify_all()
        except (ConnectionError, TimeoutError) as exc:
            if clock() < self.peer.stop:
                self.errors.append(type(exc).__name__)
        except Exception as exc:
            self.errors.append(type(exc).__name__)

    def route(self, i, due):
        with self.cv:
            ready = self.peer.ready39.is_set()
            sample = clock()
            remaining = len(self.rows[0])-self.cursor[0]
            info = tcp39(self.sockets[0]) if i else [None]*6
            require((not ready or i >= 2) and (ready or not self.seen))
            if ready and not self.seen:
                self.seen = self.reserve = True
            elif self.reserve and remaining == 0 and info[:3] == [0, 0, 0]:
                self.reserve = False
            lane = i if i < 2 else int(self.reserve)
            self.routes.append([lane, sample-due, int(ready), remaining, *info])
            return lane

    def send(self, i):
        due = self.peer.at + i * self.step
        time.sleep(max(0, due-clock()) / NS)
        s = clock()
        deadline = s + TIMEOUT
        lane = self.route(i, due)
        if not self.fast and i < 2:
            self.open(lane, deadline)
        sock = self.sockets[lane]
        limit(sock, deadline)
        x = dict(i=i, due=due, s=s, r=None)
        with self.cv:
            x['w'] = clock()
            self.rows[lane].append(x)
        sock.sendall(encode(self.peer.packet('q', self.flow, i, x['w'])) + b'\n')
        x['a'] = clock()
        if not self.fast:
            with self.cv:
                while x['r'] is None:
                    left = deadline - clock()
                    if left <= 0:
                        break
                    self.cv.wait(left / NS)
                end = clock()
                x['timed_out'] = x['r'] is None
                ok = x['r'] is not None and x['r'] < deadline
                log('tx', f=self.flow, i=i, s=s, e=end, p=self.ports[lane],
                    c=self.connected[lane], w=x['w'], a=x['a'], r=x['r'],
                    stage='response', status='ok' if ok else 'timeout')

    def run(self):
        try:
            if self.fast:
                time.sleep(max(0, self.peer.at-300_000_000-clock()) / NS)
                for lane in (0, 1):
                    self.open(lane, self.peer.at)
            for i in range(self.total):
                self.send(i)
            for reader in self.readers:
                reader.join(max(0, self.peer.stop+50_000_000-clock()) / NS)
                require(not reader.is_alive())
        except Exception as exc:
            self.errors.append(type(exc).__name__)
        finally:
            for sock in self.sockets:
                if sock is not None:
                    sock.close()
            if self.errors:
                self.peer.error()
            for i in range(0, len(self.routes), 40):
                log('route39', f=self.flow, i=i, v=self.routes[i:i+40])
            if self.fast:
                for lane in (0, 1):
                    v = [[x['i']] + [x[k]-x['due'] if x.get(k) is not None else None
                                     for k in ('s','w','a','r')] for x in self.rows[lane]]
                    record39('tx', lane, self.ports[lane], self.connected[lane],
                             v, self.errors[0] if self.errors else None)


'''


def apply(s: str) -> str:
    if hashlib.sha256(s.encode('utf-8')).hexdigest() != PIN:
        raise ValueError('expected exact regrant38 thin probe')
    for before, after in (
        ('class Probe:', TRANSPORT + 'class Probe:'),
        ('    def ping_fast(self, pair):', """    def ping_fast(self, pair):
        if pair == 'ct':
            return Dual39(self, 'ct_fast').run()"""),
        ('    def transmit(self, f):', """    def transmit(self, f):
        if f == 'ct_keep':
            return Dual39(self, f).run()"""),
        ('                    return self.echo_fast(sock, addr, accepted, f, data, received, buf)',
         """                    if f == 'ct_fast':
                        return echo39(self, sock, addr, accepted, data, received, buf)
                    return self.echo_fast(sock, addr, accepted, f, data, received, buf)"""),
    ):
        if s.count(before) != 1:
            raise ValueError('changed probe interface')
        s = s.replace(before, after)
    compile(s, 'probes.py', 'exec')
    return s
