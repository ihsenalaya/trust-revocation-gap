# HTTP04 sur AKS — un retrait inter-nœuds avec le filtre eBPF seul

**Verdict scientifique FAIL sur un essai complet et vérifié.** La perte de joignabilité distante s'accompagne de la perte de la sonde de santé locale sur la cible. Le contrat exige que cette sonde reste disponible. Le témoin non ciblé est resté joignable. Cet essai exploratoire reste hors des dénominateurs historiques et NeuVector.

## Requêtes réussies dès la première tentative

Une connexion TCP neuve par GET, une requête toutes les 250 ms par flux et une échéance de 180 ms. Les colonnes suivent les créneaux programmés. Le signal de retrait intervient à 5 s et celui de réautorisation à 65 s.

| Flux | Avant, 5 s | Retrait, 60 s | Retour, 15 s | Ensemble, 80 s |
|---|---:|---:|---:|---:|
| Client vers cible | 20/20 | 11/240 | 48/60 | 79/320 |
| Cible vers elle-même, 127.0.0.1 | 20/20 | 11/240 | 48/60 | 79/320 |
| Client vers témoin | 20/20 | 240/240 | 60/60 | 320/320 |
| Témoin vers lui-même | 20/20 | 240/240 | 60/60 | 320/320 |

Sur chacun des deux flux cible, les 241 échecs sont des expirations pendant la connexion, dont 229 dans la fenêtre de retrait et 12 au retour. Aucune erreur explicite de connexion refusée. Le champ agrégé du lecteur qui vérifie les trois flux hors client vers cible est faux à cause de la boucle locale de la cible. Les deux flux du témoin réussissent intégralement.

## Bornes temporelles

T0 est la décision de retrait du moteur, observée à **+1,306840225 s** par rapport au signal programmé. La décision signée de retour sert d'origine distincte pour les deux dernières lignes. Les bornes en secondes incluent l'incertitude d'horloge de chaque extrémité et sont arrondies vers l'extérieur à la milliseconde. Le signe négatif signifie que la réponse a précédé l'origine. Une expiration est datée à sa constatation. La cadence ne permet pas de dater le premier paquet perdu.

| Événement | Client vers cible | Boucle locale cible |
|---|---:|---:|
| Dernière réponse avant T0 | −0,051 à −0,030 | −0,056 à −0,035 |
| Dernière réponse réussie sous retrait depuis T0 | +1,195 à +1,216 | +1,193 à +1,214 |
| Première expiration de la série stable depuis T0 | +1,624 à +1,645 | +1,624 à +1,645 |
| Confirmation par la cinquième depuis T0 | +2,625 à +2,646 | +2,625 à +2,646 |
| Première réponse depuis la décision de retour | +1,033 à +1,054 | +1,021 à +1,042 |
| Cinquième réponse depuis la décision de retour | +2,033 à +2,054 | +2,021 à +2,042 |

Le chemin local lit le retrait entre **+1,381 et +1,402 s** depuis T0 et l'active entre **+1,382 et +1,403 s**. L'autorisation suivante redevient active entre **+0,987 et +1,008 s** depuis sa décision. Ces intervalles proviennent de l'application locale journalisée, séparément des observations HTTP.

Dans les 60 s de retrait, **5/234** requêtes distantes engagées avec certitude après T0 réussissent. Une réponse distante réussit donc encore au-delà de +1 s. En prenant toute la période délimitée par les deux décisions, y compris les créneaux du début du retour précédant la réautorisation, la proportion est de **5/242**. Entre les bornes certaines des deux activations locales, les 241 tentatives distantes et les 241 tentatives locales n'ont donné lieu à aucune réception HTTP enregistrée sur la cible. Après la décision de retour, quatre des 52 tentatives sur chaque flux cible expirent encore.

## Interprétation et vérification

La [fonction guard](../../../trg-3-1-ebpf-enforcement/lecture/agent/guard.c) conditionne le passage au bail du cgroup, sans exception pour la boucle locale. La [sonde](../../neuvector/live/web.go) s'exécute dans le même conteneur. Le comportement est compatible avec ce périmètre de filtrage. Les compteurs augmentent de 241 paquets entrants et 241 sortants entre les deux extrémités des 80 s. Le delta total de 476 calculé entre le premier et le dernier échantillon de refus exclut les bords. Ces compteurs agrégés ne relient pas chaque paquet à une tentative. L'attribution individuelle reste **INCONCLUSIVE**. La perte de la sonde locale n'établit ni la mort du processus ni l'arrêt du service applicatif.

NeuVector était en observation passive. Le [rejeu](../../pilot/contribution/replay.py) vérifie la paire de copies privées, signatures et génération, horloges, identités, programme, observations, absence de quarantaine concurrente dans le périmètre surveillé et réautorisation. Le [CSV](ebpf.csv) conserve les dénominateurs, les délais signés en nanosecondes et les empreintes des preuves, du lanceur et des images. Les champs communs au bras sont répétés sur chaque flux et ne doivent pas être additionnés. Une cellule vide indique une mesure sans valeur disponible ou sans objet. Les préfixes `before`, `during` et `after` désignent les créneaux, `rx` les réceptions applicatives corrélées.

Recalcul sur les copies privées avec le dossier 3.1 de référence et le double reçu relu. Le contrôle par empreintes du dépôt public vérifie les fichiers expurgés.

```bash
python3 -I -B export.py --aks "$aks31" "$dual" --check
sha256sum --quiet -c SHA256SUMS
```

Cette observation unique avec connexions neuves ne mesure ni les sessions persistantes ni un avantage causal par rapport à une autre configuration. Aucune extrapolation à la production.
