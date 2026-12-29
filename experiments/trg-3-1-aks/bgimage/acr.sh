#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# One explicit submission to an authorized registry. No source download locally.
set -euo pipefail
[[ $# == 3 && "$1" =~ ^[a-zA-Z0-9]{5,50}$ && "$2" =~ ^[0-9a-f]{40}$ ]] || exit 64
case "$3" in
  control|gate) file=Dockerfile ;;
  bench|agent) file="$3.Dockerfile" ;;
  *) exit 64 ;;
esac
context="https://github.com/ihsenalaya/trust-revocation-gap.git#$2:experiments/trg-3-1-aks/bgimage"
az acr build --registry "$1" --platform linux/amd64 --timeout 600 \
  --file "$file" --target "$3" --image "trg/bg-$3:{{.Run.ID}}" --no-logs --no-wait "$context"
