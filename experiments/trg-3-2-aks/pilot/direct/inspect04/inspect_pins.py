"""C04 only. Root metadata of the exact Pod directory, no BPF operation or file data."""
import fcntl
import hashlib
import json
import os
import re
import stat
import time

FLAGS = os.O_DIRECTORY | os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW
NAMES = ['trg31_counts', 'trg31_egress', 'trg31_ingress', 'trg31_lease']
UID = r'[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}'


def properties(fd):
    s = os.fstat(fd)
    return dict(uid=s.st_uid, mode=oct(stat.S_IMODE(s.st_mode)), device=s.st_dev, inode=s.st_ino,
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
                flags = parts[5].split(',')
                result[key] = dict(fs=fs, ro='ro' in flags and 'rw' not in flags)
    if len(result) != 3 or not all(v['ro'] for v in result.values()) or result['pins']['fs'] != 'bpf':
        raise ValueError('mount')
    return result


def leaf(fd, pod):
    if not re.fullmatch(UID, pod):
        raise ValueError('identity')
    top = os.open('trg32', FLAGS, dir_fd=fd)
    try:
        children=sorted(os.listdir(top))
        parent=dict(**properties(top), count=len(children))
        if children != [pod] or not parent['secure']:
            return parent
        d = os.open(pod, FLAGS, dir_fd=top)
        try:
            entries=sorted(os.listdir(d))
            local=parent['pod']=dict(**properties(d),count=len(entries))
            parent['pod_uid']=pod
            if entries!=NAMES or not local['secure']:
                return parent
            # lstat metadata only. Never open a pinned object, even for reading.
            items=[]
            for name in NAMES:
                s=os.stat(name,dir_fd=d,follow_symlinks=False)
                if (not stat.S_ISREG(s.st_mode) or s.st_uid!=0 or s.st_nlink!=1
                        or s.st_dev!=local['device'] or s.st_mode & 0o022):
                    return parent
                items.append([name,s.st_dev,s.st_ino,s.st_mode,s.st_uid,s.st_gid,s.st_nlink,s.st_ctime_ns])
            if sorted(os.listdir(d))!=entries or sorted(os.listdir(top))!=children:
                raise ValueError('unstable')
            local.update(entries=entries, inventory_sha256=hashlib.sha256(
                json.dumps(items,separators=(',',':')).encode('ascii')).hexdigest())
            return parent
        finally:
            os.close(d)
    finally:
        os.close(top)


def inspect(inventory,pod):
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
            if kind=='pins' and names==['trg32'] and info['secure']:
                info['trg32']=leaf(fd,pod)
            if kind=='state':
                info['durable_candidate']=info['secure'] and info['fs'] not in ('tmpfs','overlay')
            if sorted(names)!=sorted(os.listdir(fd)):
                raise ValueError('unstable')
    finally:
        for fd in reversed(fds):
            os.close(fd)
    return result


def retained(first,second,pod):
    pins,gates,state=first['pins'],first['gates'],first['state']
    folder=pins.get('trg32',{})
    local=folder.get('pod',{})
    return bool(first==second and all(m['ro'] and m['secure'] for m in (pins,gates,state))
        and pins['fs']=='bpf' and gates['count']==0 and state['durable_candidate']
        and state['count']==1 and pins['count']==folder.get('count')==1 and folder.get('secure')
        and folder.get('pod_uid')==pod and local.get('secure') and local.get('count')==4
        and local.get('entries')==NAMES and re.fullmatch('[a-f0-9]{64}',local.get('inventory_sha256','')))


def main():
    report=dict(version='trg32-readonly-inventory-v1', empty_verified=False,
        retained_inventory_verified=False, cgroup_removed='unknown', links_detached='unknown',
        programs_verified=False, pins_removed=False)
    try:
        pod=os.environ['TARGET_UID']
        if not re.fullmatch(UID,pod):
            raise ValueError('uid')
        with open('/proc/sys/kernel/random/boot_id',encoding='ascii') as f:
            if f.read().strip()!=os.environ['EXPECTED_BOOT']:
                raise ValueError('boot')
        report['boot_verified']=True
        report['start_ns']=time.time_ns()
        report['first']=inspect(mounts(),pod)
        time.sleep(1)
        report['second']=inspect(mounts(),pod)
        report['end_ns']=time.time_ns()
        report['retained_inventory_verified']=retained(report['first'],report['second'],pod)
    except Exception as exc:
        report['error_type']=type(exc).__name__
        report['errno']=getattr(exc,'errno',None)
    print(json.dumps(report,separators=(',',':')))


if __name__=='__main__':main()
