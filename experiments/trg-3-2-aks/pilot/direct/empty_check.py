"""One-shot diagnostic. Never follows links, reads state contents or touches pins."""
import fcntl
import json
import os
import stat
import time

FLAGS = os.O_DIRECTORY | os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW


def properties(fd):
    s = os.fstat(fd)
    return dict(uid=s.st_uid, mode=oct(stat.S_IMODE(s.st_mode)),
                secure=stat.S_ISDIR(s.st_mode) and s.st_uid == 0 and not (s.st_mode & 0o022))


def mounts():
    result = {}
    with open('/proc/self/mountinfo', encoding='utf8') as src:
        for line in src:
            parts = line.split()
            if parts[4] in ('/pins', '/gates', '/state'):
                key = parts[4][1:]
                if key in result:
                    raise ValueError('ambiguous')
                fs = parts[parts.index('-')+1]
                result[key] = dict(fs=fs, ro='ro' in parts[5].split(','))
    if len(result) != 3 or not all(v['ro'] for v in result.values()):
        raise ValueError('mount')
    return result


def inspect(inventory):
    result = {}
    fds = []
    try:
        for kind in ('gates', 'pins', 'state'):
            fd = os.open('/'+kind, FLAGS)
            fds.append(fd)
            if kind == 'gates':
                fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
            names = os.listdir(fd)
            info = result[kind] = dict(**inventory[kind], **properties(fd), count=len(names))
            if kind == 'pins' and names == ['trg32']:
                child = os.open('trg32', FLAGS, dir_fd=fd)
                fds.append(child)
                info['trg32'] = dict(**properties(child), count=len(os.listdir(child)))
            if kind == 'state':
                info['durable_candidate'] = info['secure'] and info['fs'] not in ('tmpfs', 'overlay')
            if sorted(names) != sorted(os.listdir(fd)):
                raise ValueError('unstable')
    finally:
        for fd in reversed(fds):
            os.close(fd)
    return result


def acceptable(snapshot):
    pins, gates = snapshot['pins'], snapshot['gates']
    return (pins['fs'] == 'bpf' and pins['secure'] and gates['secure'] and gates['count'] == 0
            and (pins['count'] == 0 or (pins['count'] == 1 and pins.get('trg32', {}).get('secure')
                                        and pins['trg32']['count'] == 0))) is True


def main():
    report = dict(version='trg32-readonly-v1', empty_verified=False)
    try:
        with open('/proc/sys/kernel/random/boot_id', encoding='ascii') as f:
            if f.read().strip() != os.environ['EXPECTED_BOOT']:
                raise ValueError('boot')
        report['boot_verified'] = True
        report['start_ns'] = time.time_ns()
        report['first'] = inspect(mounts())
        time.sleep(1)
        report['second'] = inspect(mounts())
        report['end_ns'] = time.time_ns()
        report['empty_verified'] = report['first'] == report['second'] and acceptable(report['first'])
    except Exception as exc:
        report['error_type'] = type(exc).__name__
        report['errno'] = getattr(exc, 'errno', None)
    print(json.dumps(report, separators=(',', ':')))


if __name__ == '__main__':
    main()

