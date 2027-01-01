"""Tableau de tous les essais, à partir des preuves publiées.

usage: summarize.py PREUVES SORTIE.csv

PREUVES contient un répertoire par essai. Tous les essais sont listés, échecs compris.
Le rôle d'un essai est fixé ici, à la main, d'après SERIE.md : il ne dépend pas de son verdict.
"""
import csv
import sys
from pathlib import Path

import analyze

ROLES = {
    "targeting-01": ("mise au point", "agent bloqué par AppArmor, avant tout retrait"),
    "targeting-02": ("mise au point", "filtre eBPF non chargé, privilèges insuffisants"),
    "targeting-03": ("mise au point", "webhook modifié par AKS, arrêt avant T0"),
    "targeting-04": ("invalide", "restes des essais précédents sur le nœud, repli en isolement total"),
    "targeting-05": ("exploratoire", "une sonde perdue avant T0"),
    "switch-01": ("défaut du script", "bascule non tentée, preuve Green enregistrée trop tard"),
    "targeting-06": ("hors série", "ancien script, terminé après l'arrêt de la série"),
    "targeting-07": ("défaut du script", "contrôle en temps réel trop tardif, isolement anticipé"),
    "targeting-08": ("défaut du script", "contrôle en temps réel trop tardif, isolement anticipé"),
    "targeting-10": ("contrôle", "script corrigé"),
    "switch-02": ("défaut du script", "lecture discordante entre ancre et décision, arrêt avant T0"),
    "switch-03": ("défaut du script", "bascule refusée à tort par la vérification de Green"),
    "switch-07": ("contrôle", "script corrigé"),
    "targeting-11": ("série", ""), "targeting-12": ("série", ""), "targeting-13": ("série", ""),
    "switch-04": ("série", ""), "switch-05": ("série", ""), "switch-06": ("série", ""),
}
VERDICTS = ("decision", "protection", "switch", "https", "isolation", "green", "removal", "ebpf_attribution")


def row(directory):
    role, note = ROLES.get(directory.name, ("?", ""))
    base = {"essai": directory.name, "role": role, "motif": note}
    try:
        a = analyze.analyze(directory)
    except Exception as e:  # un essai interrompu tôt n'a pas toutes les traces
        return dict(base, motif=(note + " ; non analysable : " + type(e).__name__).strip(" ;"))
    t, r = a.get("traffic", {}), a.get("removal", {})
    base.update(
        run=a.get("run"), protection_ms=a.get("protection_ms"),
        commande_bascule_ms=a.get("switch_command_ms"), premiere_reponse_green_ms=t.get("first_green_response_ms"),
        isolement_ms=a.get("isolation_ms"), isolement_apres_demande_ms=a.get("isolation_after_full_request_ms"),
        blue_vu_present_ms=r.get("last_seen_present_ms"), blue_vu_disparu_ms=r.get("first_seen_gone_ms"),
        requetes_echouees=t.get("failures"), echecs_avant_isolement=t.get("failures_before_isolation"),
        trou_max_entre_succes_ms=t.get("max_gap_between_successes_ms"),
        coupures_agent_avant_t0=a.get("agent", {}).get("cuts_while_trusted"),
        echecs_avant_t0=t.get("failures_before_t0"),
        departs_en_retard=t.get("late_dispatch_over_50ms"),
        requetes_blue_apres_t0=a.get("residual_blue_access_log", {}).get("completed_after_t0"),
        requetes_blue_apres_bascule=a.get("residual_blue_access_log", {}).get("completed_after_switch_command"),
        blue_webhook_recu_apres_activation=a.get("server_side", {}).get("webhook_received_after_selective"),
        blue_https_recu_apres_isolement=a.get("server_side", {}).get("app_received_after_full"),
        **{"verdict_" + k: a.get("verdicts", {}).get(k) for k in VERDICTS})
    return base


def main():
    rows = [row(p) for p in sorted(Path(sys.argv[1]).iterdir()) if p.is_dir()]
    names = list(dict.fromkeys(k for r in rows for k in r))
    with open(sys.argv[2], "w", newline="") as f:
        w = csv.DictWriter(f, names, lineterminator="\n")
        w.writeheader()
        w.writerows(rows)
    print(len(rows), "essais")


if __name__ == "__main__":
    main()
