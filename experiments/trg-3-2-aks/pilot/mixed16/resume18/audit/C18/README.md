# C18 sur B · relecture anticipée après mise en sécurité

**Le pilote a été exécuté. L'effet spécifique de la relecture anticipée reste non mesuré.** La condition de déclenchement documentée dans le [correctif](../../../coherence/README.md) ne s'est jamais présentée. Le journal signé ne contient aucun marqueur de discordance éligible. Le contrôle `early_mixed` vaut NOT_RUN, avec 0 reprise et 0 réouverture sur ce chemin. Conclure à une réduction de la coupure de C15 serait injustifié.

| Mesure sur le même nœud | C17 | C18 |
|---|---:|---:|
| Retrait temporaire, T2 depuis sa décision (ms) | 698,780–698,852 | 667,574–667,589 |
| Rétablissement, T2 depuis sa décision (ms) | 720,154–720,164 | 682,259–682,269 |
| Dernier retrait, T2 depuis sa décision (ms) | 727,557–727,572 | 680,254–680,266 |
| Début du refus commun puis confirmation depuis cette décision (ms) | 932,822 puis 2 114,257 | 890,649 puis 2 070,563 |
| Créneaux cible sur 216 s | 3 456 | 3 456 |
| Écritures TCP achevées | 2 579 | 2 599 |
| Reçues par les serveurs | 2 256 | 2 276 |
| Refus pour génération antérieure | 100 | 84 |
| Dont différées strictes | 96 | 80 |
| Refus pour expiration d'opération | 4 | 11 |
| Acceptations et incréments, sur toute la trace | 2 152 | 2 181 |
| Reprise en 120 s, connexions neuves | 960/960 | 960/960 |
| Reprise en 120 s, persistantes vers la cible | 476/480 | 469/480 |
| Reprise en 120 s, persistantes depuis la cible | 480/480 | 480/480 |
| Réponses témoins en 216 s | 3 456/3 456 | 3 456/3 456 |
| Temps CPU des processus client et cible en 216 s | 4,925 s | 4,903 s |

Le calendrier demandé est inchangé. Le temps réellement disponible entre décision de réautorisation et dernier retrait varie. Il atteint 127,992 s dans C18 contre 125,997 s dans C17. Comparer les totaux d'exécution sur toute la trace sans tenir compte de cette différence serait trompeur. La fenêtre commune de reprise donne 11 échéances manquées sur 1 920 au lieu de 4. Toutes concernent le même sens du flux persistant. Les âges aux contrôles vont de 371,719 à 2 869,799 ms, au-delà de 180 ms. Les 1 909 opérations éligibles ont toutes été exécutées. Les 80 différés stricts n'ont produit aucune exécution.

Entre la réouverture et le dernier retrait, les 128 observations du renouvellement indiquent un état de confiance, sans Pending, indisponibilité ou expiration de bail. Le lecteur ne relève pas de réception interdite après activation du retrait final. Les fermetures de connexion ne prouvent pas le rejet par le filtre. Continuité FAIL et verdict intégré INCONCLUSIVE. Une variation sur une seule réalisation sans appel du chemin corrigé ne peut pas être imputée à ce chemin.

Le [CSV des opérations](operations.csv) et le [compte rendu des contrôles](result.json) se vérifient par `python -I -B pilot/mixed16/resume18/audit/review_app.py 18` depuis la racine de l'expérience. Les temps d'activation et les observations de l'agent proviennent du [rejeu des archives signées](../README.md). [Résultat de référence](../../../app/C17/README.md).

## Fermeture du périmètre C18

La capture, le préfixe et les pièces de fermeture ont été relus sur les deux comptes. Le retrait des permissions et la restauration des six modèles sont confirmés. Comme pour [C16 et C17](../../../audit/FERMETURE.md), le contrôle du chemin du cgroup a renvoyé errno=2. L'inventaire des épingles est conservé. Aucun retrait natif n’est certifié.

| Pièce | SHA-256 |
|---|---|
| Capture | `23bb59787a6d424d46963cfd6fa810e56f9b9f88f3eeacdfda209bc1e15839c3` |
| Préfixe | `aedaadb8e21ed2f287043825f470a4c677baa54678963be53226d3d5e17cd994` |
| Inventaire | `9c7dd42feee07f4b1d5198a99cd49582a7575625de965d9475326bf1b09c92ac` |
| Retrait du permis | `215882db106523c98d52316fed356ae059c427e1b87831f340d26191ddb297e2` |
| Restauration locale | `03867654c831e678ca8a0040f5d1c82ecac0fefc774a2b00352693c11f0c028b` |
