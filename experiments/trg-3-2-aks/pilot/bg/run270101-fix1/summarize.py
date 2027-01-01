"""Tableau des essais de la variante fix1, à partir des preuves publiées.

usage: summarize.py PREUVES SORTIE.csv

Mêmes colonnes et mêmes règles que ../run261231/summarize.py, plus les relectures de l'agent corrigé.
Le rôle d'un essai est fixé ici d'après SERIE.md : il ne dépend pas de son verdict.
"""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "run261231"))
import analyze  # noqa: E402
import summarize  # noqa: E402

summarize.ROLES = {"%s-%d" % (pilot, n): ("contrôle" if n == 20 else "série", "agent corrigé")
                   for pilot in ("targeting", "switch") for n in (20, 21, 22, 23)}
summarize.ROLES.update({"switch-%d" % n: ("complément", "agent corrigé, script réparé") for n in (24, 25, 26)})
base_row = summarize.row


def row(directory):
    events = [json.loads(line) for line in analyze.text(directory, "agent-a.jsonl").splitlines()
              if line.startswith("{")]
    return dict(base_row(directory), **{
        "relectures_agent": max((e.get("decision_rereads", 0) for e in events), default=None),
        "relectures_epuisees": max((e.get("decision_rereads_exhausted", 0) for e in events), default=None)})


summarize.row = row
if __name__ == "__main__":
    summarize.main()
