#!/usr/bin/env python3
"""Install checksum-verified Kubernetes 1.29.0 envtest binaries locally.

Source: kubernetes-sigs/controller-tools GitHub release envtest-v1.29.0.
No running cluster is used or modified. Requires network only for installation.
"""
import hashlib
import io
import pathlib
import platform
import tarfile
import urllib.request

BASE = pathlib.Path(__file__).resolve().parent.parent
VERSION = '1.29.0'


def main():
    os_name = platform.system().lower()
    arch = {'x86_64': 'amd64', 'aarch64': 'arm64', 'arm64': 'arm64'}.get(platform.machine())
    if os_name not in ('linux', 'darwin') or not arch:
        raise SystemExit('Use Linux/macOS amd64/arm64, or install envtest manually.')
    dest = BASE / 'operator/bin/k8s' / f'{VERSION}-{os_name}-{arch}'
    binaries = ['etcd', 'kube-apiserver', 'kubectl']
    if all((dest / name).is_file() for name in binaries):
        print(dest)
        return
    name = f'envtest-v{VERSION}-{os_name}-{arch}.tar.gz'
    url = f'https://github.com/kubernetes-sigs/controller-tools/releases/download/envtest-v{VERSION}/{name}'
    with urllib.request.urlopen(url + '.sha512', timeout=60) as response:
        expected = response.read().decode().split()[0]
    with urllib.request.urlopen(url, timeout=60) as response:
        archive = response.read()
    if hashlib.sha512(archive).hexdigest() != expected:
        raise SystemExit('envtest archive checksum mismatch')
    dest.mkdir(parents=True, exist_ok=True)
    with tarfile.open(fileobj=io.BytesIO(archive), mode='r:gz') as tf:
        for binary in binaries:
            members = [m for m in tf.getmembers() if m.isfile() and pathlib.PurePosixPath(m.name).name == binary]
            if len(members) != 1:
                raise SystemExit(f'expected exactly one {binary} in envtest archive')
            (dest / binary).write_bytes(tf.extractfile(members[0]).read())
            (dest / binary).chmod(0o755)
    print(dest)


if __name__ == '__main__':
    main()
