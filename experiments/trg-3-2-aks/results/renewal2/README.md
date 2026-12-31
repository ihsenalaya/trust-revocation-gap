# C08 — relecture après refus et retrait sur le premier nœud

**Verdict global INCONCLUSIVE.** Ce pilote intra-nœud de 80 s conserve le journal retiré en génération 197. C07 s’était interrompu avant activation. La restauration du placement et du journal a été contrôlée avant C08. Le nouveau Pod reçoit une autorisation à partir de la génération 198. Le retrait final porte la génération 233. Les contrôles portent sur 214 reçus signés et 8 flux TCP de 320 créneaux chacun.

## Ce que les sondes établissent

La décision de retrait T0 intervient 10,977 s après l’origine du plan. La cible répond à 176 des 176 requêtes entièrement antérieures à T0. Quatre requêtes supplémentaires, une par flux cible, commencent 22,696 à 23,750 ms **après** T0 et réussissent avant l’activation du refus T2. Quatre autres requêtes de transition échouent. Elles ont commencé avant T2. Le témoin réussit 1 280 requêtes sur 1 280 sur toute la fenêtre.

La réception T1 survient entre 400 825 953 et 400 826 443 ns après T0. Le tableau donne les deux bornes exactes en nanosecondes. T2 se situe entre 416,532 et 416,547 ms. Le premier échec est observé à +453,172 ms. La séquence commune commence à +523,868 ms et sa confirmation intervient à +1 703,592 ms. Après T2 et la marge temporelle, aucune des 1 096 tentatives côté cible ne réussit. Ce dénominateur inclut 26 puis 30 créneaux sur sockets persistantes fermées, respectivement dans les sens client vers cible et cible vers client. Chacun de ces flux présente également un délai d’envoi dépassé. Le critère de stabilité historique conserve donc `unstable_or_closed`.

Les compteurs entre le premier reçu de refus et le dernier reçu dans la fenêtre progressent de 10 refus entrants et de 533 refus sortants, sans progression des autorisations. En entrée, les compteurs spécifiques aux SYN et aux données ne progressent pas. Les compteurs agrégés ne relient pas chaque paquet à une tentative. La NetworkPolicy et la politique Cilium sont présentes, sans trace Hubble par paquet, flux CRI continu ni pointage indépendant de la livraison des reçus. Une attribution exclusive au mécanisme noyau demeure impossible.

## Pourquoi deux relectures ne suffisent pas à établir un gain de disponibilité

Les reçus 20 et 117 indiquent `journal_changed`. Chacune des sept lectures initiales paraît réussie au niveau HTTP et du décodage. Le journal a changé entre ses deux observations. Les reçus signés de relecture 21 et 118 portent le numéro du refus initial. L’agent ne crédite aucune nouvelle autorisation dans la génération refusée.

| Générations | Début de relecture après reçu de refus | État lu à la reprise | Durée du refus jusqu’à autorisation |
| --- | ---: | --- | ---: |
| 204 → 205 | 166,913 ms | En attente | 1 006,635 à 1 006,660 ms |
| 227 → 228 | 164,366 ms | Autorisé | 262,052 à 262,078 ms |

Le créneau d’écriture du contrôleur pour 205 chevauche la seconde lecture du journal. Pour 228, il est entièrement compris entre les deux lectures. Les quatre reçus sont antérieurs au démarrage des sondes. La dernière réouverture précède les sondes de 7,429 s environ. Les résultats avant T0 ne quantifient donc pas la disponibilité pendant ces incidents. Le diagnostic signé ne contient ni corps HTTP ni preuve de tentatives de relecture interrompues avant l’étape de décision.

## Lecture des fichiers

- `pilotes.csv` conserve les indicateurs C05/C06 et ajoute les diagnostics de relecture. Le délai des étapes est relatif à T0, sauf indication explicite d’une autre origine.
- `flux.csv` sépare les fenêtres avant T0, transition et après T2 avec les mêmes marges temporelles que le lecteur antérieur. Un créneau de sonde n’implique pas une émission réseau.
- `fermetures.csv` indique les instants relatifs au début des sondes. Les champs de trafic vides signifient que la période n’est pas observée. La projection ajoute les refus de lecture antérieurs au trafic aux six périodes `pending`. La ligne 205 en attente est comprise dans le refus allant de 204 à 205. Les huit lignes décrivent sept intervalles distincts. Leurs durées ne s’additionnent pas.

## Reproduction hors ligne

Depuis la racine de l’expérience 3.2, avec Python doté de `cryptography`, définir `WORK` vers la racine privée contenant les dossiers originaux des pilotes C04 à C08. Les fragments et les artefacts de contrôle C07 restauré sont nécessaires. Le lecteur ne contacte aucun service. Les entrées publiques seules ne permettent pas de refaire le contrôle cryptographique des captures.

```sh
H=824cdf3a687b8f62ea08e8d98cd708549fcad456a8026ede8ebbdf8bef8421e5
python3 -I -B pilot/resume08/test_replay08.py --work "$WORK" --manifest-sha "$H"
python3 -I -B pilot/resume08/replay08.py "$WORK" --manifest-sha "$H"
python3 -I -B results/renewal2/export08.py "$WORK" --manifest-sha "$H"
```

La dernière commande compare les trois CSV octet par octet. Ajouter `--out` suivi d’un répertoire neuf pour une copie distincte. Un code de retour 0 signifie que le rejeu est cohérent. Il ne valide pas à lui seul l’efficacité. Un code 3 signale une preuve refusée ou inaccessible.
