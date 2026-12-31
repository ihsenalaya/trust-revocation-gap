# Relecture après refus de lecture

## Ce que montre C06

L’agent a fermé l’accès à +2 459,292 ms après le début du plan, dans le reçu 119 marqué `decision_unavailable`. La carte porte encore g193, avec `Grant=0` et `Pending=0`. Le commit `TRUSTED` de g194 avait été encadré par le contrôleur entre +2 286,584 et +2 297,970 ms. L’observateur a vu la décision g194 appliquée dans sa lecture de +2 500,563 à +2 509,245 ms. La lecture normale suivante a rouvert la carte à +3 504,799 ms, soit une interruption de 1 045,5 ms. Le retrait g197 a eu lieu plus tard, à +10 771,953 ms.

Les quatre flux de la cible ont dépassé leur délai sur chacun des créneaux 10 à 14. Le flux entrant persistant dépasse encore son délai au créneau 15. Les compteurs du noyau augmentent de 10 en entrée et de 12 en sortie entre les reçus 119 et 120. Ces compteurs ne désignent pas les requêtes individuelles. Les sept refus de lecture C06 sont proches du commit suivant la génération précédemment admise, dont six avant le début des sondes. Une coexistence momentanée de versions différentes est plausible. Les champs historiques de temps de la décision conservée appartiennent à g193 et ne datent pas la lecture en échec. La cause exacte demeure indéterminée pour C06.

## Variante indépendante

`renewal.py` part du contexte Pending original des pilotes C06 et C07. Le contrôleur, le noyau, les droits, les délais de bail et les critères des sondes sont conservés. Une lecture anticipée supplémentaire est possible après fermeture effective de l’accès pour un seul Pod précédemment autorisé. L’écriture du refus, la relecture de carte, la vérification des liens et la publication du reçu signé doivent toutes avoir réussi.

La variante repère une rupture de transport, une erreur HTTP transitoire, une lecture incomplète du corps, une modification des versions au cours de la lecture ou un décalage constaté entre les générations du canal et du journal. Un échec d’authentification, du plancher durable ou de publication du refus ne déclenche pas la reprise. Un retrait authentifié par le journal est conservé. Aucune valeur issue d’une lecture interrompue ne peut servir d’autorisation. Le code ne tente aucune nouvelle ouverture avec l’ancienne génération.

Le planificateur existant attend 125 ms et exige au moins 250 ms disponibles. Le contexte des E/S se termine au plus tard au premier des trois termes suivants, soit l’échéance du contexte parent, l’ancienne échéance locale ou le prochain tic moins 25 ms. La condition est contrôlée avant et après l’attente. Une seule réconciliation complète peut être ajoutée par tic nominal d’une seconde. Pour une cible, un cycle complet coûte une liste et dix lectures GET. Aucun délai réel maximal d’E/S non interruptible n’est déduit de ces bornes.

Après `decision_unavailable`, l’ancien bail reste fermé. Une réouverture au passage supplémentaire exige une nouvelle génération strictement supérieure, au moins égale à toute génération déjà authentifiée pendant la lecture interrompue et de preuve identique en cas d’égalité. L’identité de la cible et de son processus, le journal signé stable de part et d’autre de la lecture, les conditions ATA, la décision appliquée, les échéances et la progression durable restent obligatoires. Un état en attente reste fermé. Un renouvellement retardé peut encore produire une interruption.

## Reçus et reproduction

L’enveloppe `trg32-agent/v1` conserve sa chaîne, sa clé, son champ `reason` et ses mesures historiques. Le champ facultatif signé `read32` figure dans le corps du reçu d’échec et, si la relecture atteint le chemin de décision, dans le reçu de cette relecture. `stage` identifie l’étape ou le sous-motif, y compris `floor` pour un refus de progression durable. `start_ns` et `end_ns` encadrent la lecture de décision sur l’horloge monotone. Chaque entrée de `gets` donne un nom fixe, les bornes externes `before_ns` et `after_ns` de l’appel et le booléen `ok` de la lecture HTTP et du décodage. La validation de contenu et la signature restent distinctes. `retry_of` indique le numéro du reçu de refus dans cette même session. Une relecture interrompue avant l’étape de décision peut ne produire aucun champ `retry_of`. Aucun identifiant supplémentaire, jeton, route ni corps HTTP n’est copié dans ce diagnostic.

Depuis cette zone, avec deux dossiers de sortie neufs et une copie de travail jetable du contexte, les commandes hors cluster sont les suivantes.

```sh
python3 -I -B renewal.py build --aks-root "$AKS31" --dest "$CTX"
cp -R "$CTX" "$BUILD"
cd "$BUILD"
export GOPROXY=off GOSUMDB=off CLANG=clang-15
bash compile.sh agent "$BUILD/out"
cd agent32
CGO_ENABLED=1 GOWORK=off GOTOOLCHAIN=local go test -buildvcs=false -mod=readonly -race -count=4 -run '^Test(Renewal|Pending)32' .
```

Le contexte final vérifié porte l’empreinte `8cfce27e43b9a13c7a3bee8e96132988b5ce69d61bef5e8b3de8750861487706`. La construction locale Linux amd64 Go 1.27.5 et Clang 15 a produit `trg-agent` de SHA-256 `bc5e7b3bdc84a1234491eec502982dd7984bf61b294dfffeac5bd2b8ef6a08c8` et `trg31.o` de SHA-256 `abfe0b7aee64615a2690bf2594a6d01154a73f0bfece7e07e722d4e0f72cd95c`. Le Dockerfile de l’agent reste inchangé. Les essais locaux vérifient notamment l’expiration, la course avec une révocation, la conservation de la preuve en cas de redémarrage, la filiation des reçus et le nombre de lectures. Aucun effet de cette variante en environnement AKS n’est déduit de ces essais. Un déploiement nécessite une image distincte épinglée et une nouvelle identité de tentative.
