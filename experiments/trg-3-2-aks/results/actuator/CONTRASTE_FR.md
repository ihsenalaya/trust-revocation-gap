# Qu'apporte le filtre eBPF à une décision TRG signée ?

**Un contraste inter-nœuds vérifié sur AKS, hors des 88, donne un verdict défavorable.** Le filtre limite les réponses distantes, mais coupe aussi la sonde de santé locale de la cible. Aucune quarantaine NeuVector n'a été demandée. Cette comparaison ne compte pour aucune des huit paires prévues contre NeuVector.

| Observation | [eBPF seul, en premier](ebpf.csv) | [Sans filtre, en second](no-filter.csv) |
|---|---:|---:|
| Signal → décision, s | 1,307 | 0,458 |
| Succès client → cible sur les 60 s après le signal | 11/240 | 240/240 |
| Succès client → cible strictement après décision dans cette fenêtre | 5/234 | 238/238 |
| Succès sonde locale de la cible sur 60 s | 11/240 | 240/240 |
| Succès sur chacun des deux flux témoin sur 80 s | 320/320 | 320/320 |
| Délai décision → activation locale | 1,383 à 1,403 s | Sans objet |
| Délai décision → premier des cinq échecs consécutifs, fin de tentative | 1,624 à 1,644 s | Non atteint |
| Succès client → cible pendant les 15 s suivant le signal de retour | 48/60 | 60/60 |
| CPU cible et contrôleur, s CPU | 1,2 | 0,9 |
| Pic RSS de ce périmètre, octets | 56 975 360 | 55 230 464 |

La différence brute est de **229 réussites de moins sur 240 créneaux**. Le chemin avec filtre inclut la transmission de la décision, les privilèges du processus et son attachement. Après activation, 0 des 229 demandes admissibles ont été reçues. La perte observée inclut le trafic de la cible vers elle-même. Le [détail de ce bras](EBPF_FR.md) sépare les fenêtres. La cible sans filtre reste joignable pendant les 320 créneaux. Le retrait y est enregistré sans transmission à un actionneur. La condition de blocage y est censurée comme prévu pour ce témoin. Le verdict du témoin est PASS.

Les deux bras ont un contrôleur signé, la même image de charge, les mêmes placements, quatre flux HTTP avec fermeture de connexion et une observation NeuVector passive. Les clés et identités diffèrent. Les deux critères temporels et les inventaires ont été vérifiés. L’empreinte des conditions communes est `6632cd114581715f34b2579679277aa957a72824c56d0686c10a3c8f881210c4`. Une première tentative sans filtre a été interrompue avant mesure, la preuve d'autorisation étant trop ancienne pour le contrôle initial. Le script de mesure est identique pour la reprise.

Une seule paire en ordre fixe ne quantifie ni la variabilité ni un effet général. Le coût inclut deux processus et ne permet pas de déduire le coût propre du noyau. Les intervalles sont des bornes de mesure. Le critère de maintien de la sonde locale échoue, ce qui empêche de valider la contribution complète. Le [bras combiné](../../pilot/contribution/combined/README.md) a rencontré un écart d'horloge hors seuil. Aucun de ses délais n’est utilisé.

## Rejeu sur les deux archives privées vérifiées

```bash
python3 -I -B ../../pilot/contribution/replay.py --aks "$aks31" "$ebpf" "$sans_filtre"
python3 -I -B export.py --aks "$aks31" "$ebpf" --check
python3 -I -B export.py --aks "$aks31" "$sans_filtre" --check
sha256sum --quiet -c SHA256SUMS
```
