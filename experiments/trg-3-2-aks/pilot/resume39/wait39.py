"""Second, separate transport revision. Apply to the same probe as A391/B391."""
import hashlib
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import probe39


def prepare(probe):
    before = '        lane = self.route(i, due)'
    after = '''        # Do not enqueue behind an already overdue echo until the client
        # has had a bounded chance to receive a signed route. The offer,
        # timeout and cutoffs still start at s, BEFORE this wait.
        if i >= 2 and not self.peer.ready39.is_set():
            with self.cv:
                head = self.cursor[0]
                stuck = head < len(self.rows[0]) and s-self.rows[0][head]['s'] >= TIMEOUT
            if stuck:
                left = due + 16_000_000 - clock()
                if left > 0:
                    self.peer.ready39.wait(left / NS)
        lane = self.route(i, due)'''
    if probe.count(before) != 1:
        raise ValueError('unexpected transport')
    out = probe.replace(before,after)
    compile(out, 'probes.py', 'exec')
    return out


if __name__ == '__main__':
    source,dest = map(Path,sys.argv[1:])
    data = prepare(probe39.project(source.read_text())).encode()
    with dest.open('xb') as f:
        f.write(data)
    print(hashlib.sha256(data).hexdigest())
