#!/bin/sh
# Linux amd64. Only an ephemeral Azure job with HTTPS access to GitHub.
set -eu
umask 077
test "$(uname -m)" = x86_64
tool=$(mktemp -d "${TMPDIR:-/tmp}/trg-cosign.XXXXXXXX")
url=https://github.com/sigstore/cosign/releases/download/v3.1.7/cosign-linux-amd64
sha=51c91de4d1a42872db0067b48518175e8cb08f6c1d53c21bdc8cb1c552f53afe
cd "$tool"
if command -v curl >/dev/null 2>&1; then
    curl -fsSL --max-time 150 --proto '=https' --proto-redir '=https' "$url" -o cosign
else
    python3 -c 'import urllib.request as q,shutil,sys
with q.urlopen(sys.argv[1],timeout=150) as r,open("cosign","xb") as f:
 if not r.url.startswith("https://"):raise ValueError("TLS")
 shutil.copyfileobj(r,f)' "$url"
fi
if command -v openssl >/dev/null 2>&1; then
    actual=$(openssl dgst -sha256 cosign | awk '{print $NF}')
else
    actual=$(sha256sum cosign | awk '{print $1}')
fi
test "$actual" = "$sha"
chmod 0500 cosign
version=$(HOME="$tool" ./cosign version 2>&1)
case "$version" in
    *v3.1.7*) printf 'cosign v3.1.7 sha256=%s\n' "$actual" >&2 ;;
    *) exit 3 ;;
esac
printf '%s/cosign\n' "$tool"
