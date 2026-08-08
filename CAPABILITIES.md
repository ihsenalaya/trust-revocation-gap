# CAPABILITIES.md — Phase 0 capability inventory

Generated: 2026-08-08. Every line below is the output of a command actually executed in this environment (WSL2 Ubuntu 22.04.5, host `LT-PF4TDNMZ`). No value here is estimated or assumed.

## 1. Toolchain versions

| Tool | Status | Version | Command |
|---|---|---|---|
| Go | present | go1.25.8 linux/amd64 | `go version` |
| Docker | present, functional | 29.1.3 (client), server 29.1.3 | `docker --version && docker info --format '{{.ServerVersion}}'` |
| kind | present | v0.31.0 (go1.25.5) | `kind version` |
| kubectl | present | v1.34.1 (kustomize v5.7.1) | `kubectl version --client` |
| kubebuilder | present | 3.14.0 | `kubebuilder version` |
| cosign | **missing → installed this session** | v3.1.3 | downloaded `cosign-linux-amd64` from GitHub releases to `~/.local/bin` (no sudo available — see §5) |
| crane | present | v0.20.3 | `crane version` |
| syft | present | 1.42.4 | `syft version` |
| grype | **missing → installed this session** | 0.116.1 | installed via anchore's `install.sh` to `~/.local/bin` |
| trivy | present | 0.69.3, DB v2 (last updated locally 2026-04-10) | `trivy version` |
| gh (GitHub CLI) | present, authenticated | 2.4.0+dfsg1 | `gh --version`, `gh auth status` |
| git | present | 2.34.1 | `git --version` |

**Deviation to declare:** `trivy`'s local vulnerability DB was last updated 2026-04-10 per its own metadata at inspection time; it self-manages updates on next invocation, but any trivy-based scan result must record the DB version/date it ran against (already required by §2.2 traceability rules) since it materially affects F09/F11-class results in Phase 3 and vulnerability counts in Phase 2.

## 2. Machine resources

```
$ nproc --all
16
$ lscpu | head -20
Architecture: x86_64, AMD Ryzen 7 PRO 7840U w/ Radeon 780M Graphics
8 cores / 16 threads, AMD-V virtualization, hypervisor=Microsoft (WSL2)
$ free -h
              total   used   free   shared  buff/cache  available
Mem:          7.1Gi   4.3Gi  121Mi  65Mi     2.7Gi        2.5Gi
Swap:         2.0Gi   134Mi  1.9Gi
$ df -h /
/dev/sdd  1007G  129G  828G  14% /
```

**Constraint to declare:** this is a shared personal WSL2 VM capped at **7.1GB RAM total**, of which only ~2.5GB was reclaimable-available at inspection time. This is materially below what a production Kubernetes node would offer. This bounds Phase 6 (scalability) interpretation regardless of artifact count — the ceiling will be memory, not the controller's algorithmic behavior, for large artifact counts. This must be stated in "Threats to validity" per §4 Phase 6 instructions, independent of the disclosure already mandated by the mission about kind-vs-production.

**Resource contention (resolved with user):** at inspection time, three unrelated kind clusters were already running on this machine (`article2-control-plane`/`article2-worker`, `greenops-control-plane`, `kubeupgrade-test-control-plane`), consuming RAM and CPU. Decision taken with the user: these will be stopped (with confirmation each time) before any Phase 4/5/6 measurement run, and restarted afterward. This is recorded here because it affects reproducibility — `RUNBOOK.md` will note that benchmark numbers assume a quiesced machine, and any deviation from that will be logged in `DEVIATIONS.md` at the time of the run.

## 3. Outbound network access (real requests, not assumed)

| Host | Result | Evidence |
|---|---|---|
| `api.github.com` | reachable | HTTP 200 on root |
| `rekor.sigstore.dev` | reachable, functional | HTTP 200 on root; `GET /api/v1/log` returned a real signed tree head (treeSize=4163431) |
| `fulcio.sigstore.dev` | reachable, functional | root path 404 (expected — not a webpage host); `GET /api/v2/trustBundle` → HTTP 200 |
| `api.osv.dev` | reachable, functional | root 404 (expected); `POST /v1/query` for `lodash@4.17.15` returned real GHSA-29mw-wpgm-hmr9 vulnerability record |
| `services.nvd.nist.gov` | reachable, functional | `GET /rest/json/cves/2.0?cveId=CVE-2021-44228` returned the real Log4Shell CVE record with live timestamps |
| `ghcr.io` | reachable | root → 301 (expected); `GET /v2/` → 401 (expected — anonymous registry v2 probe without auth token, standard behavior) |
| `registry-1.docker.io` | reachable | root → 404 (expected — not a webpage host); `GET /v2/` → 401 (expected, same reason as ghcr.io) |
| `api.deps.dev` | reachable, functional | `GET /v3/systems/npm/packages/lodash` returned real package version history |

No outbound proxy is configured (`env | grep -i proxy` empty). All eight mandated endpoints are reachable with no proxy and returned genuine, live data — this is better connectivity than the mission's default assumption, and no experiment in Phase 2 needs to be pre-emptively descoped for network reasons.

**NVD rate limit (no API key):** six back-to-back `cves/2.0` requests without a key all returned HTTP 200 (≈0.5s each). NVD's documented public limit without a key is 5 requests per rolling 30-second window (vs. 50/30s with a key); the burst above did not trigger a 403, but Phase 2's bulk historical collection (hundreds of CVEs) will still need to self-throttle to that documented limit to avoid being blocked mid-collection, since a short burst succeeding is not proof the full-volume collection will. **No NVD API key is available in this environment.** Requesting one requires a human to submit an email address at `nvd.nist.gov/developers/request-an-api-key` and click a confirmation link — this cannot be done unattended by the agent. Phase 2 will proceed keyless and this will be declared as a dimensioning constraint (lower throughput, longer collection wall-clock time) rather than worked around.

## 4. GitHub / CI capability

```
$ gh auth status
github.com
  ✓ Logged in to github.com as ihsenalaya
  ✓ Git operations for github.com configured to use https protocol.
  ✓ Token: *******************
```

`gh` is authenticated with a working token. Repo name availability was checked (`gh repo view ihsenalaya/trust-revocation-gap` → not found, i.e. free). **Decision taken with the user:** create a new **public** repository `ihsenalaya/trust-revocation-gap`, push to it, and use `gh workflow run` / `gh run download` for real (not simulated) GitHub Actions execution in Phase 8/9's reproducibility campaigns. If any workflow trigger fails at that stage, it will be logged in `FAILURES.md` per §2.3 and the corresponding claim marked `NOT_RUN`, never silently assumed successful.

## 5. Privilege constraints

No passwordless `sudo` is available in this shell (`sudo mv ... /usr/local/bin/cosign` failed: "a password is required"). This is not a blocker: `~/.local/bin` is writable and already first on `PATH`, and both missing tools (`cosign`, `grype`) were installed there successfully. Any future tool needing a true system-level install (e.g. an apt package with C library dependencies not available as a static binary) may be blocked by this and will be logged in `FAILURES.md` if encountered, with a user-mediated `sudo` step requested at that time rather than worked around.

## 6. Phase-0 exit-gate determination — what is realizable

| Experiment / mission requirement | Realizable in this environment? | Basis |
|---|---|---|
| Phase 1 — formal model, Go lattice + property tests, operator on kind | **Yes** | Go, kubebuilder, kind, kubectl, docker all present and functional (verified with a real `docker run hello-world` pull+run, and pre-existing kind clusters proving kind/docker interop already works on this host) |
| Phase 2 — real corpus + OSV/NVD/GH/Rekor timestamp collection | **Yes, keyless-NVD-throttled** | All 8 endpoints reachable and returned real data; NVD keyless rate limit is the binding constraint, not reachability — collection wall-clock time will be longer than with a key, declared as such |
| Phase 2 — 200+ image corpus via registry metadata (crane/skopeo-style, no full pulls needed for manifest-level data) | **Yes** | `ghcr.io`/`registry-1.docker.io` `/v2/` respond correctly (401 anonymous, meaning the standard anonymous-token flow applies); `crane` is installed and functional |
| Phase 3 — offline replayable fault bench | **Yes** | No live dependency required at replay time by construction; build-time trace capture depends on Phase 2 collectors, already feasible |
| Phase 4 — baselines: Kyverno, Trivy Operator, Sigstore Policy Controller | **Yes, resource-constrained** | Installable via Helm/manifests on kind (network confirmed); binding constraint is the 7.1GB RAM ceiling and pre-existing cluster contention, mitigated by stopping unrelated clusters during runs (agreed with user) |
| Phase 4/5 — GitHub Actions long campaigns, real triggered runs | **Yes** | `gh` authenticated with working token; new public repo agreed with user |
| Phase 6 — scalability, N≥30 repetitions | **Partially — declare real N** | CPU (16 threads) is ample; RAM (7.1GB, shared host) is the likely limiting factor at high artifact counts, which is itself a valid finding for H4 as long as it's reported as this host's ceiling, not a production claim (mission already requires this framing) |
| cosign/Sigstore signing & verification collectors | **Yes** | cosign v3.1.3 now installed and functional |
| SBOM / vulnerability collectors (syft, grype, trivy) | **Yes** | All three present and functional; trivy DB freshness is logged per-run per the traceability rule already in §2.2 |

**No experiment in the mission's plan is being descoped at Phase 0.** The only two open constraints are (a) NVD keyless throughput, which lengthens Phase 2's collection time but does not block it, and (b) shared-host RAM, which bounds how large Phase 6's artifact-count sweep can go before the ceiling is the host rather than the controller — both are declared here in advance, per the mission's own anti-silent-descoping rule (§2.1), rather than discovered and quietly worked around later.

## 7. Decisions taken with the user at Phase 0 (not assumed)

1. GitHub repository: new **public** repo `ihsenalaya/trust-revocation-gap`.
2. Resource contention: the three pre-existing unrelated kind clusters (`article2`, `greenops`, `kubeupgrade-test`) will be stopped, with confirmation each time, before Phase 4/5/6 measurement runs, and restarted afterward.

---

Phase 0 exit gate: **met.** Proceeding to repository creation and Phase 1.
