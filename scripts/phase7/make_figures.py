#!/usr/bin/env python3
"""Phase 7: the six mandatory figures, generated from real data only (see
analyze_and_plot.py for provenance of every number). PDF (vector, for
LaTeX) + PNG (quick review) for each. Print-readable fonts; every series
distinguished by linestyle/marker/hatch as well as color, since the
mission requires figures to remain legible in black-and-white print.
"""
import json
import pathlib
import sys

import numpy as np
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import analyze_and_plot as A  # reuse the exact same real-data loaders

BASE = pathlib.Path(__file__).resolve().parents[2]
RESULTS = BASE / "results"
OUT = RESULTS / "phase7"
FIG_DIR = OUT / "figures"
FIG_DIR.mkdir(parents=True, exist_ok=True)

plt.rcParams.update({
    "font.size": 12,
    "axes.labelsize": 12,
    "axes.titlesize": 13,
    "legend.fontsize": 10,
    "xtick.labelsize": 10,
    "ytick.labelsize": 10,
    "font.family": "DejaVu Sans",
})

LINESTYLES = ["-", "--", "-.", ":", (0, (3, 1, 1, 1))]
MARKERS = ["o", "s", "^", "D", "v", "P"]
HATCHES = ["//", "\\\\", "xx", "..", "++", "oo"]


def save(fig, name):
    fig.savefig(FIG_DIR / f"{name}.pdf", bbox_inches="tight")
    fig.savefig(FIG_DIR / f"{name}.png", dpi=200, bbox_inches="tight")
    plt.close(fig)
    print(f"wrote {name}.pdf / .png", file=sys.stderr)


def fig1_trg_decomposition():
    """Grouped boxplots per decay class: the propagation-plane proxy vs
    Delta_rec+Delta_enf, log y-axis."""
    cert_validity, inclusion = A.load_rekor_fulcio_raw()
    nvd_lag, ghsa_lag = A.load_multisource_lag_raw()
    enf = A.load_enforcement()
    rec_enf_revoked = np.array([t["delta_rec_plus_enf_s"] for t in enf if t["fault_mode"] == "revoked" and t["status"] == "ok" and t.get("delta_rec_plus_enf_s") is not None])
    rec_enf_vuln = np.array([t["delta_rec_plus_enf_s"] for t in enf if t["fault_mode"] == "critical_vuln" and t["status"] == "ok" and t.get("delta_rec_plus_enf_s") is not None])

    fig, ax = plt.subplots(figsize=(8, 5))
    data = [cert_validity, rec_enf_revoked, ghsa_lag, rec_enf_vuln]
    labels = ["Fulcio cert\nvalidity\n(Δ_prop proxy)", "Δ_rec+Δ_enf\n(revocation)",
              "GHSA−OSV lag\n(Δ_pub proxy)", "Δ_rec+Δ_enf\n(critical vuln)"]
    positions = [1, 2, 3.5, 4.5]
    bp = ax.boxplot(data, positions=positions, widths=0.7, patch_artist=True, showfliers=True)
    for i, (patch, hatch) in enumerate(zip(bp["boxes"], HATCHES)):
        patch.set_hatch(hatch)
        patch.set_facecolor("white")
        patch.set_edgecolor("black")
    ax.set_yscale("log")
    ax.set_xticks(positions)
    ax.set_xticklabels(labels)
    ax.set_ylabel("Seconds (log scale)")
    ax.set_title("TRG decomposition by decay class:\npropagation-plane proxy vs. detection+enforcement")
    ax.axvline(2.75, color="gray", linestyle=":", linewidth=1)
    ax.text(1.5, ax.get_ylim()[1] * 0.5, "revocation class", ha="center", fontsize=10, style="italic")
    ax.text(4.0, ax.get_ylim()[1] * 0.5, "vulnerability class", ha="center", fontsize=10, style="italic")
    ax.grid(axis="y", which="both", alpha=0.3)
    save(fig, "fig1_trg_decomposition_by_decay_class")


def fig2_ecdf():
    cert_validity, inclusion = A.load_rekor_fulcio_raw()
    nvd_lag, ghsa_lag = A.load_multisource_lag_raw()
    series = [
        ("Fulcio cert validity (Δ_prop)", cert_validity),
        ("Rekor inclusion latency (Δ_prop)", inclusion),
        ("NVD−OSV publication lag (Δ_pub proxy)", np.abs(nvd_lag[nvd_lag != 0]) if len(nvd_lag) else nvd_lag),
        ("GHSA−OSV publication lag, excl. backfill (Δ_pub proxy)", np.abs(ghsa_lag[ghsa_lag != 0]) if len(ghsa_lag) else ghsa_lag),
    ]
    fig, ax = plt.subplots(figsize=(8, 5.5))
    for i, (label, x) in enumerate(series):
        x = np.sort(x[x > 0])
        if len(x) == 0:
            continue
        y = np.arange(1, len(x) + 1) / len(x)
        ax.plot(x, y, label=f"{label} (n={len(x)})", linestyle=LINESTYLES[i % len(LINESTYLES)],
                marker=MARKERS[i % len(MARKERS)], markevery=max(1, len(x) // 15), markersize=5, color=f"C{i}")
    ax.set_xscale("log")
    ax.set_xlabel("Seconds (log scale)")
    ax.set_ylabel("Empirical CDF")
    ax.set_title("Empirical CDFs: Δ_pub and Δ_prop, by source")
    ax.legend(loc="lower right", fontsize=9)
    ax.grid(alpha=0.3)
    save(fig, "fig2_ecdf_delta_pub_prop_by_source")


def fig3_cost_vs_tau():
    scal = A.load_scalability()
    fig, ax = plt.subplots(figsize=(7.5, 5))
    strategies = [("", "PeriodicUniform"), ("-naiverecheckall", "NaiveRecheckAll"), ("-adaptive", "Adaptive")]
    any_plotted = False
    for i, (suffix, label) in enumerate(strategies):
        taus, ratios = [], []
        for tau in [2, 5, 10, 20]:
            match = [t for t in scal if t.get("config_label") == f"rate-tau{tau}-n10{suffix}" and t["status"] == "ok"]
            if match:
                taus.append(tau)
                ratios.append(match[-1]["saturation_ratio"] * 100)
        if taus:
            any_plotted = True
            ax.plot(taus, ratios, label=label, linestyle=LINESTYLES[i % len(LINESTYLES)],
                    marker=MARKERS[i % len(MARKERS)], markersize=8, color=f"C{i}", linewidth=2)
    ax.set_xscale("log")
    ax.set_xticks([2, 5, 10, 20])
    ax.set_xticklabels(["2", "5", "10", "20"])
    ax.set_xlabel("Staleness budget τ (s)")
    ax.set_ylabel("Achieved / ideal check rate (%)")
    ax.set_title("External cost efficiency vs. τ, by scheduler (N=10)")
    if any_plotted:
        ax.legend()
    ax.grid(alpha=0.3)
    save(fig, "fig3_external_cost_vs_tau_by_scheduler")


def fig4_pareto_front():
    enf = A.load_enforcement()
    strategies = ["audit", "block-new-replicas", "prevent-rollout", "quarantine", "evict"]
    # Real (x,y) per strategy is degenerate (several strategies share the
    # exact same point, e.g. prevent-rollout and quarantine both land at
    # (1.0, 0.0)) - a small, fixed, disclosed label offset per point avoids
    # overlapping text without altering any plotted data point itself.
    label_offsets = {
        "audit": (10, 5), "block-new-replicas": (10, 5),
        "prevent-rollout": (10, 18), "quarantine": (10, -18), "evict": (10, 5),
    }
    fig, ax = plt.subplots(figsize=(7.5, 6))
    for i, s in enumerate(strategies):
        revoked = [t for t in enf if t["fault_mode"] == "revoked" and t["strategy"] == s and t["status"] == "ok"]
        exposure_reduction = []
        for t in revoked:
            nominal = t["nominal_replicas"]["ready"] or 1
            during = t["replicas_during_enforcement"]["ready"]
            exposure_reduction.append(1 - during / nominal)
        exposure_reduction_mean = float(np.mean(exposure_reduction)) if exposure_reduction else 0.0

        blip = [t for t in enf if t["fault_mode"] == "transient_blip" and t["strategy"] == s and t["status"] == "ok"]
        false_degradation_cost = float(np.mean([1.0 if t.get("aggressive_action_fired") else 0.0 for t in blip])) if blip else 0.0

        ax.scatter(false_degradation_cost, exposure_reduction_mean, s=200, marker=MARKERS[i % len(MARKERS)],
                   color=f"C{i}", edgecolor="black", zorder=3, label=s)
        ax.annotate(s, (false_degradation_cost, exposure_reduction_mean),
                    textcoords="offset points", xytext=label_offsets[s], fontsize=10)
    ax.set_xlabel("H3 cost: fraction of benign transient blips triggering an aggressive action")
    ax.set_ylabel("H2 benefit: exposure reduction during real enforcement\n(1 − replicas serving compromised artifact / nominal)")
    ax.set_title("Security–availability Pareto front by enforcement strategy")
    ax.annotate(
        "Note: this axis is replica-count-based and does not credit\n"
        "quarantine's real network-isolation mechanism (NetworkPolicy) -\n"
        "quarantine genuinely blocks traffic to existing replicas without\n"
        "changing their count, which this specific proxy cannot see.\n"
        "Disclosed limitation, not a claim quarantine is ineffective.",
        xy=(0.02, 0.55), xycoords="axes fraction", fontsize=8, style="italic",
        bbox=dict(boxstyle="round", facecolor="lightyellow", edgecolor="gray"))
    ax.set_xlim(-0.05, 1.05)
    ax.set_ylim(-0.05, 1.15)
    ax.grid(alpha=0.3)
    save(fig, "fig4_pareto_front_enforcement_strategies")


def fig5_a3_monotone_appraisal():
    d = json.loads((OUT / "h3_monotonicity_illustration.json").read_text())
    without = d["without_monotone_appraisal"]
    with_ = d["with_monotone_appraisal"]
    fig, axes = plt.subplots(1, 2, figsize=(11, 4.5), sharey=False)

    ax = axes[0]
    ax.plot(without["samples_t_s"], without["reported_age_s"], marker="o", color="C3", linewidth=2)
    ax.axhline(5, color="gray", linestyle=":", label="degradedCeiling=5s")
    ax.set_title("Without monotone appraisal\n(real bug, FAILURES.md F-2026-08-09-09)")
    ax.set_xlabel("Time since fault injected (s)")
    ax.set_ylabel("Reported evidence age (s)")
    ax.set_ylim(-1, 12)
    ax.annotate("5 real, logged failures\nconfirmed via controller logs\n— age never accumulates,\nDEGRADED never reached",
                (5, 1), fontsize=9, ha="center")
    ax.legend(fontsize=9)
    ax.grid(alpha=0.3)

    ax = axes[1]
    t = with_["samples_t_s"] + [10 + x for x in with_["recovery_after_fault_cleared_samples_t_s"]]
    age = with_["reported_age_s"] + with_["recovery_reported_age_s"]
    states = with_["trust_state"] + with_["recovery_trust_state"]
    colors = ["C0" if st == "TRUSTED" else "C1" for st in states]
    ax.plot(t, age, color="black", linewidth=1.5, zorder=1)
    ax.scatter(t, age, c=colors, s=60, zorder=2, edgecolor="black")
    ax.axhline(5, color="gray", linestyle=":", label="degradedCeiling=5s")
    ax.axvline(10, color="gray", linestyle="--", linewidth=1, label="fault cleared")
    ax.set_title("With monotone appraisal (fixed)\nsame real fault, same artifact")
    ax.set_xlabel("Time (s)")
    ax.set_ylabel("Reported evidence age (s)")
    from matplotlib.lines import Line2D
    handles = [Line2D([0], [0], marker="o", color="w", markerfacecolor="C0", markersize=8, label="TRUSTED"),
               Line2D([0], [0], marker="o", color="w", markerfacecolor="C1", markersize=8, label="DEGRADED"),
               Line2D([0], [0], color="gray", linestyle=":", label="degradedCeiling=5s")]
    ax.legend(handles=handles, fontsize=9)
    ax.grid(alpha=0.3)

    fig.suptitle("Real, measured behavior under continuous source unavailability (H3-adjacent)", y=1.02)
    save(fig, "fig5_a3_monotone_vs_nonmonotone_appraisal")


def fig6_scalability_limiting_factor():
    scal = A.load_scalability()
    fig, axes = plt.subplots(1, 2, figsize=(11, 4.5))

    ax = axes[0]
    ns, sats = [], []
    for n in [5, 10, 20, 30]:
        match = [t for t in scal if t.get("config_label") == f"nsweep-n{n}-tau5" and t["status"] == "ok"]
        if match:
            ns.append(n)
            sats.append(match[-1]["saturation_ratio"] * 100)
    ax.plot(ns, sats, marker="o", color="C0", linewidth=2, markersize=8)
    ax.set_xlabel("Number of artifacts N (τ=5s)")
    ax.set_ylabel("Achieved / ideal check rate (%)")
    ax.set_title("Saturation grows with N\n(single-worker reconcile queue)")
    ax.grid(alpha=0.3)

    ax = axes[1]
    before = [t for t in scal if t.get("config_label") == "nsweep-n30-tau5" and t["status"] == "ok"]
    after = [t for t in scal if t.get("config_label") == "nsweep-n30-tau5-concurrency4" and t["status"] == "ok"]
    labels = ["1 worker\n(default)", "4 workers"]
    values = [before[-1]["saturation_ratio"] * 100 if before else 0, after[-1]["saturation_ratio"] * 100 if after else 0]
    bars = ax.bar(labels, values, color=["C3", "C2"], edgecolor="black", hatch="//")
    bars[1].set_hatch("..")
    for b, v in zip(bars, values):
        ax.text(b.get_x() + b.get_width() / 2, v + 1, f"{v:.1f}%", ha="center", fontsize=11)
    ax.set_ylabel("Achieved / ideal check rate (%)")
    ax.set_title("The fix, demonstrated (N=30, τ=5s):\nraising MaxConcurrentReconciles")
    ax.grid(axis="y", alpha=0.3)

    fig.suptitle("Scalability limiting factor: identified and demonstrated by measurement", y=1.02)
    save(fig, "fig6_scalability_limiting_factor")


def main():
    fig1_trg_decomposition()
    fig2_ecdf()
    fig3_cost_vs_tau()
    fig4_pareto_front()
    fig5_a3_monotone_appraisal()
    fig6_scalability_limiting_factor()


if __name__ == "__main__":
    main()
