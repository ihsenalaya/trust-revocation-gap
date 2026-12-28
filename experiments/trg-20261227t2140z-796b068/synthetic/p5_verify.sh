#!/usr/bin/env bash
set -euo pipefail
export GOPROXY=off GOTOOLCHAIN=local
root=$(pwd -P)
printf '{"Replace":{"%s/work/operator/internal/scheduling/p5_budget_test.go":"%s/synthetic/p5_budget_test.go"}}\n' "$root" "$root" > synthetic/p5-overlay.json
cd work/operator
go test -mod=readonly -overlay="$root/synthetic/p5-overlay.json" -count=1 -run TestP5CandidateIntervals -v ./internal/scheduling
