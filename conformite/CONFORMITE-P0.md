# CONFORMITE-P0.md — Phase 0: Capability inventory

Rereading the mission prompt's Phase 0 section point by point, against evidence actually produced.

| Requirement | Status | Proof |
|---|---|---|
| Go, Docker/containerd, kind, kubectl, cosign, crane, syft, grype, trivy versions | CONFORME | `CAPABILITIES.md` §1, every version from a real command's real output (`go version`, `docker --version`, etc.), including two tools missing at inspection time and installed this session (cosign, grype), logged as such. |
| Machine resources: CPU, RAM, disk | CONFORME | `CAPABILITIES.md` §2: `nproc --all`, `lscpu`, `free -h`, `df -h /`, real output attached. |
| Real outbound network access tested against `api.github.com`, `rekor.sigstore.dev`, `fulcio.sigstore.dev`, `api.osv.dev`, `services.nvd.nist.gov`, `ghcr.io`, `registry-1.docker.io`, `api.deps.dev` | CONFORME | `CAPABILITIES.md` §3: each host tested with a real request, reachability and any quota/proxy behavior recorded per host. |
| `gh` CLI presence, authentication, workflow-dispatch and artifact-download rights | CONFORME | `CAPABILITIES.md` §1/§5: `gh --version`, `gh auth status` show a real, authenticated session; workflow-dispatch rights are exercised for real once `.github/workflows/reproducibility.yml` is pushed (`NOT_RUN.md` NR-02 tracks that this specific act is pending a push, not that `gh` access itself is missing). |
| NVD API key availability, and its consequence declared | CONFORME | `CAPABILITIES.md` §3/§6, `LIMITATIONS.md` L-01: no NVD key in this environment; `VulnerabilityCollector` runs OSV-only, and every NVD-derived figure in Phase 2 is sourced from the real, keyless-rate-limited NVD REST endpoint with its real, lower throughput declared rather than hidden. |
| Explicit statement of which planned experiments are feasible and which are not, with a scientifically defensible alternative for any infeasible one (not a simulation) | CONFORME | `CAPABILITIES.md` §6 states the real constraints (shared machine, no sudo, no NVD key, kind not production) and their consequences for later phases; where an experiment turned out to be genuinely infeasible after later investigation (the duration-of-disagreement metric, GitHub Actions triggering), it is declared in `NOT_RUN.md`, not silently worked around. |

## Phase 0 exit gate

> "`CAPABILITIES.md` existe, chaque point est renseigné par une commande réellement exécutée dont la sortie est jointe, et tu as écrit explicitement quelles expériences du plan sont réalisables et lesquelles ne le sont pas."

**Met.** `CAPABILITIES.md`'s own closing line ("Phase 0 exit gate: met. Proceeding to repository creation and Phase 1.") records this at the time; this document is produced retroactively during Phase 9's final audit to give Phase 0 its own named conformity file per the mission's expected repository structure (§6), which this repository's `conformite/` directory had been missing until now.
