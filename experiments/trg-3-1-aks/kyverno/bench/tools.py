"""Fetch only tool binaries pinned from each publisher's release asset metadata."""
from pathlib import Path
import hashlib, urllib.request, tarfile, tempfile
TOOLS=[
    ("sigstore/cosign","v3.1.7","cosign-linux-amd64","cosign",
     "51c91de4d1a42872db0067b48518175e8cb08f6c1d53c21bdc8cb1c552f53afe"),
    ("kyverno/kyverno","v1.20.0","kyverno-cli_v1.20.0_linux_x86_64.tar.gz","kyverno",
     "06b8f3ca7b5626473be8fb4d343ad54ab84e317142766f72420e7d44b80942e2")]
for repo,version,name,binary,pin in TOOLS:
    dest=Path("/opt")/binary
    with tempfile.TemporaryFile() as f:
        h=hashlib.sha256()
        try:
            with urllib.request.urlopen(f"https://github.com/{repo}/releases/download/{version}/{name}",timeout=60) as r:
                if not r.url.startswith("https://"):raise ValueError("TLS")
                while b:=r.read(1048576):
                    if f.tell()>384*1024**2:raise ValueError("size")
                    h.update(b)
                    f.write(b)
        except Exception as e:raise RuntimeError(str(getattr(e,"code","fetch"))) from None
        if h.hexdigest()!=pin:raise ValueError("digest")
        f.seek(0)
        if name.endswith(".gz"):
            with tarfile.open(fileobj=f,mode="r:gz") as tg:
                entries=[x for x in tg if x.name.split("/")[-1]==binary and x.isfile()]
                if len(entries)!=1:raise ValueError("archive")
                dest.write_bytes(tg.extractfile(entries[0]).read())
        else:dest.write_bytes(f.read())
        dest.chmod(0o500)
        print("TOOL",binary,version,pin,flush=True)
