"""Synthèse publique française calculée à partir des tableaux reproduits."""
import csv
import json
from pathlib import Path


def read(path):
    with path.open(encoding="utf-8", newline="") as src:
        return list(csv.DictReader(src))


def n(x,d=4):
    if x is None or x=="":
        return "—"
    t=f"{float(x):,.{d}f}"
    return (t.rstrip("0").rstrip(".") if d else t).replace(","," ").replace(".",",").replace("-","−")


def interval(x):
    if not x["ic95_inf_s"]:
        return "—"
    return n(x["ic95_inf_s"])+" à "+n(x["ic95_sup_s"])


def report(d):
    rows=read(d/"resume.csv")
    strata=read(d/"sensibilites.csv")
    state=json.loads((d/"etat.json").read_bytes())
    selection=read(d/"cohorte.csv")
    http=read(d/"http.csv")
    old=read(d/"historique.csv")
    news=read(d/"independante.csv")
    h="historique"
    g="independante"
    by={(r["cohorte"],r["ecart"],r["population"]):r for r in rows}
    keys=[("rekor_validite","Intégration Rekor − début de validité"),
          ("nvd_osv","NVD − OSV"),("ghsa_osv","GHSA − OSV"),("ghsa_nvd","GHSA − NVD¹")]
    def table(cohort):
        out=["| Écart signé | n | Négatifs | Zéros | Positifs | Médiane (s) | Médiane (h) | IC à 95 % (s) |",
             "|:--|--:|--:|--:|--:|--:|--:|:--|"]
        for code,title in keys:
            for label,desc in [("paires",""),("trois_sources",", trois sources"),
                               ("hors_mai_2022",", hors mai 2022"),("mai_2022",", mai 2022")]:
                x=by.get((cohort,code,label))
                if not x:continue
                out.append("| "+" | ".join([title+desc,x["n"],x["negatifs"],x["nuls"],x["positifs"],
                    n(x["mediane_s"]),n(x["mediane_h"]),interval(x)])+" |")
        return "\n".join(out)
    def yearly():
        out=["| Année de publication OSV | NVD − OSV, n | Médiane (h) | GHSA − OSV, n | Médiane (h) |",
             "|:--|--:|--:|--:|--:|"]
        data={(x["niveau"],x["ecart"]):x for x in strata if x["cohorte"]==h and
              x["axe"]=="annee_osv" and x["population"]=="paires"}
        for year in sorted(set(k for k,_ in data)):
            cells=[year]
            for metric in ("nvd_osv","ghsa_osv"):
                x=data.get((year,metric),{})
                cells.extend([x.get("n","0"),n(x.get("mediane_h"),5)])
            out.append("| "+" | ".join(cells)+" |")
        return "\n".join(out)
    def statuses(key):
        levels=state["comptes"][key]
        return ", ".join(n(v,0)+" "+{
            "ok":"exploitables", "absent":"absentes", "retire":"retirées ou rejetées",
            "non_demande":"non demandées","cle_incompatible":"clés incompatibles",
            "ambigu":"ambiguës","date_absente":"sans date","date_invalide":"dates invalides",
            "transport":"erreurs de transport","format":"formats non exploitables",
            "limite_taille":"hors taille","http":"erreurs HTTP"}[k]for k,v in sorted(levels.items()))
    contacts={s:sum(int(r["n"]) for r in http if r["source"]==s and r["etat"]!="non_demande")
              for s in ("ghsa","nvd","osv")}
    stop=("Le journal reste partiel. Les mois et sources non consultés sont identifiés séparément."
          if state["etat"]=="partiel" else
          "La suite du journal a conservé le préfixe et suivi la sélection initiale, sans répéter d’appel.")
    def size(metric):
        return int(by[g,metric,"paires"]["n"])
    support=[size("ghsa_osv"),size("nvd_osv")]
    precision=("Les deux appariements avec OSV atteignent le seuil indicatif de 385 paires."
               if min(support)>=385 else "La cible indicative de 385 paires n’est pas atteinte pour tous les appariements avec OSV.")
    if not contacts["osv"]:
        precision+=" Aucune consultation OSV n’a eu lieu dans cette nouvelle série. L’absence de mesures ne décrit pas la disponibilité du service."
    gt=by[g,"ghsa_nvd","paires"]
    compare=""
    if int(gt["n"]):
        compare=(f"Sur les {gt['n']} paires GHSA–NVD disponibles, GHSA porte une date antérieure dans "
                 f"{gt['negatifs']} cas et une date postérieure dans {gt['positifs']} cas. "
                 f"La médiane signée est de {n(gt['mediane_h'])} h. ")
        if state["etat"]=="partiel":
            compare+="L’ordre des appels suit le calendrier des avis. Les mois observés en premier ne représentent pas les mois manquants."
    mods=[]
    for k in ("ghsa","nvd","osv"):
        x=by[g,k+"_modification","paires"]
        if int(x["n"]):
            mods.append(f"{n(x['mediane_h'])} h pour {k.upper()} (n = {x['n']})")
    changed="La médiane de modification moins publication vaut "+", ".join(mods)+"."
    wanted=sum(int(x["avant_ou_le_7"])for x in selection)
    # Les faits historiques textuels sont ancrés aux deux fichiers d'entrée gelés.
    return f"""# RQ1 · Que mesurent les dates de publication ?

**Les écarts varient fortement selon les avis retenus.** Dans l’historique, la médiane NVD moins OSV passe de 1 056,1965 s à 251,3325 s lorsque la présence d’une date GHSA devient obligatoire. La médiane GHSA moins OSV passe de 24,0061 h à 3,1402 h en retirant les avis GHSA datés de mai 2022.

Les dates déclarées ne permettent pas de mesurer la première disponibilité auprès d’un client. Elles ne s’ajoutent à aucun des délais expérimentaux TRG.

## Recalcul historique

{table(h)}

¹ La différence GHSA moins NVD est une comparaison exploratoire ajoutée dans l’[avenant](../AVENANT.md). Les lignes de population se recouvrent. Les zéros et les écarts négatifs sont conservés. Le tiret signale une statistique non calculée.

**Rekor.** Sur 1 000 indices distincts, 56 n’ont pas de début de validité extrait. Les couples disponibles sont 0/2 en 2022, 15/23 en 2023, 37/51 en 2024, 259/273 en 2025 et 633/651 en 2026, selon l’année d’intégration. Les médianes correspondantes, lorsqu’elles existent, sont 1, 21, 18 et 18 s. L’heure de début de validité X.509 peut différer de l’émission effective et de la signature. L’intégration est horodatée par Rekor. La plus grande différence atteint 68 575 s. Cette table seule ne certifie ni l’autorité émettrice de chaque certificat ni le temps de propagation d’une révocation.

**Couverture des CVE.** Les 300 identifiants sont distincts. OSV fournit 275 dates, NVD 298 et GHSA 277. Il manque 25 réponses OSV, 23 GHSA et une NVD, avec une erreur NVD supplémentaire. Les absences se recouvrent. Une CVE n’a aucune date. À elle seule, l’année d’identifiant 2026 rassemble 22 des 25 absences OSV pour 77 des 300 identifiants. Le filtre des trois sources conserve 252 CVE. Hors mai 2022 il en conserve 154, avec des médianes de 2 936,932 s pour NVD moins OSV et 11 075,545 s pour GHSA moins OSV.

**Origine et précision.** La [documentation des champs](../SOURCES.md) distingue la date de publication déclarée, la modification et l’observation par requête. L’extraction historique prenait la première entrée NVD et le premier avis GHSA renvoyés. La NVD encode ici 298 dates à la milliseconde sans suffixe, interprétées en UTC selon sa documentation. Les 277 dates GHSA sont à la seconde UTC. OSV fournit 213 dates à la milliseconde et 62 à la seconde, en UTC. Avec une marge d’une unité affichée sur chaque borne, l’ordre reste sensible pour 160/944 couples Rekor et 126/274 couples NVD–OSV, zéros inclus. Les deux écarts négatifs GHSA moins OSV, −7 225,869 et −598 281,888 s, dépassent largement cette marge.

**Concentration.** Sur 277 avis GHSA, 99 sont datés de mai 2022, dont 98 appariés avec OSV. Les 13 et 24 mai en regroupent 28 et 46. Au total, 49 lignes GHSA partagent leur horodatage exact avec une autre. Le [rattrapage d’avis historiques NVD annoncé par GitHub](https://github.blog/changelog/2022-06-08-all-historical-nvd-advisories-are-now-listed-on-github/) rend plausible un effet d’importation. La cause de chaque regroupement reste inconnue. Les deux sources peuvent aussi partager un amont, comme le montre la [documentation des sources OSV](https://google.github.io/osv.dev/data/). Les égalités n’établissent pas une diffusion instantanée.

### Sensibilité à l’année de publication OSV

{yearly()}

En datant les périodes par OSV, la médiane GHSA moins OSV est de 22 886,73 h avant mai 2022 (119 paires), 24,01 h pendant le mois (4) et 2,58 h après (130). Dater le filtre par GHSA donne une population différente, exposée dans le premier tableau. Les petites strates restent descriptives. Les [sensibilités](sensibilites.csv) détaillent années CVE, années par source, périodes et heures UTC. Les [regroupements](regroupements.csv) isolent jours et instants communs.

## Cohorte indépendante par identifiants

Les 24 premières pages mensuelles de la [GitHub Advisory Database](https://github.com/advisories) ont fourni 2 400 avis publiés de janvier 2024 à décembre 2025 et classés reviewed lors du relevé. Les exclusions portent sur 329 avis sans clé unique, 19 avis retirés et 2 CVE historiques. Sur 2 050 avis admissibles, le rang déterministe a fixé 20 CVE par mois, soit 480 CVE disjointes des 300 historiques. La première page mensuelle surreprésente les débuts de mois. Les sept premiers jours regroupent {wanted}/480 observations. Cette sélection restreint toute généralisation.

L’interruption de capacité a suivi les 24 pages GHSA et les 15 premiers lots NVD. {stop} Le journal comporte {contacts['ghsa']} appels GHSA, {contacts['nvd']} lots NVD et {contacts['osv']} appels OSV. Sur les 480 CVE fixées, les états sont les suivants.

- GHSA — {statuses("ghsa")}.
- NVD — {statuses("nvd")}.
- OSV — {statuses("osv")}.

{table(g)}

{compare}

{changed} Ces mises à jour peuvent inclure des révisions de fond ou de métadonnées. Le motif ne figure pas dans les données conservées.

{precision} Le calcul de précision vise une proportion sous indépendance théorique. Il ne garantit pas la précision des médianes. Les IC historiques reproduisent 5 000 tirages de lignes, sans modéliser les importations communes. Les IC de la nouvelle série rééchantillonnent les mois GHSA entiers, à partir de huit mois observés, avec 5 000 tirages. Ils ne corrigent pas les biais de sélection ou les données manquantes. Les [bornes de sensibilité](bornes_positifs.csv) portent sur la fraction strictement positive et non sur la médiane.

**This product uses the NVD API but is not endorsed or certified by the NVD.** Les dates sont projetées à partir de [GitHub Advisory Database](https://github.com/advisories), [NVD](https://nvd.nist.gov/) et, selon couverture, [OSV](https://osv.dev/). [Sources et attributions](../SOURCES.md) · [Plan initial](../PROTOCOLE.md) · [Table de synthèse](resume.csv) · [Couverture et états](etats.csv)
"""


def write(dest):
    with (dest/"RQ1.md").open("x", encoding="utf-8") as out:
        out.write(report(dest))
