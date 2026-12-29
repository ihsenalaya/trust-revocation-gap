#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Extract pinned LLVM, without package installation in the builder.
set -euo pipefail
umask 077
test "$(go env GOHOSTOS)/$(go env GOHOSTARCH)" = linux/amd64
test "$(go env GOVERSION)" = go1.27.5
test "$(dpkg --print-architecture)" = amd64
test "$(. /etc/os-release && printf '%s' "$VERSION_CODENAME")" = bookworm
mkdir /tools /packages
cd /packages
mkdir lists debs
chmod 0755 /packages /packages/lists
chown _apt /packages/debs
echo 'deb [signed-by=/usr/share/keyrings/debian-archive-keyring.gpg] https://deb.debian.org/debian bookworm main' > archive.list
chmod 0644 archive.list
args=(-o Dir::Etc::sourcelist=/packages/archive.list -o Dir::Etc::sourceparts=- \
      -o Dir::State::lists=/packages/lists -o Acquire::Retries=2 -o Acquire::Languages=none)
apt-get "${args[@]}" update
cd debs
v='1:15.0.6-4+b1'
extra=()
for pkg in libz3-4 libedit2 libbsd0 libmd0 libffi8 libtinfo6 libxml2 libicu72 liblzma5 libzstd1 zlib1g; do
  if [[ "$(dpkg-query -W -f='${db:Status-Status}' "$pkg" 2>/dev/null || true)" = installed ]]; then
    dpkg-query -W -f='base ${Package} ${Version}\n' "$pkg"
  else
    extra+=("$pkg")
  fi
done
apt-get "${args[@]}" download "clang-15=$v" "libclang-cpp15=$v" "libllvm15=$v" "${extra[@]}"
sha256sum -- *.deb
for pkg in *.deb; do dpkg-deb --extract "$pkg" /tools; done
