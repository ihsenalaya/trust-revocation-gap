#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail
[[ $# == 1 && "$1" =~ ^[a-zA-Z0-9]{5,50}$ ]] || exit 64
cd "$(dirname "$0")"
az acr build --registry "$1" --platform linux/amd64 --timeout 600 \
  --file Dockerfile --image 'trg/agent:{{.Run.ID}}' --no-logs --no-wait .
