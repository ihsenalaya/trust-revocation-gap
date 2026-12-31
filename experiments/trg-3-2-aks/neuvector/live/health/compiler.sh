#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Bookworm compiler extraction from agentimage/prepare.sh in the AKS 3.1 recipe.
set -euo pipefail
umask 077
mkdir /recipe /packages /tools
# Use the signed Bookworm package index in a private APT lists folder.
# Unpack exactly the compiler and shared libraries, without executing deb scripts.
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
# Installed runtime libraries are immutable inputs of the pinned builder.
# APT cannot download security-only versions from the main Bookworm archive.
extra=()
for pkg in libz3-4 libedit2 libbsd0 libmd0 libffi8 libtinfo6 libxml2 libicu72 liblzma5 libzstd1 zlib1g; do
  if [[ "$(dpkg-query -W -f='${db:Status-Status}' "$pkg" 2>/dev/null || true)" = installed ]]; then
    dpkg-query -W -f='base ${Package} ${Version}\n' "$pkg"
  else
    extra+=("$pkg")
  fi
done
apt-get "${args[@]}" download "clang-15=$v" "libclang-cpp15=$v" "libllvm15=$v" "${extra[@]}"
sha256sum -- *.deb | tee /recipe/packages.sha256
for pkg in *.deb; do dpkg-deb --extract "$pkg" /tools; done
LD_LIBRARY_PATH=/tools/usr/lib/x86_64-linux-gnu:/tools/lib/x86_64-linux-gnu:/tools/usr/lib/llvm-15/lib "$CLANG" --version
