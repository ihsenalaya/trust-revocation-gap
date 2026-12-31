# Fresh‑3, admission applicative par créneau

Cette variante est un contrôle coopératif séparé. Elle conserve les 80 créneaux par flux à 200 ms d'intervalle, l'échéance absolue de 130 ms depuis chaque créneau, l'image noyau épinglée, le journal et l'ancre 3.2, les générations appliquées sur la cible et la connexion persistante initiale. Elle modifie le **moment et la condition d'une écriture persistante**. Elle ne constitue donc pas une répétition de Fresh‑2 à charge TCP identique.

## Motif et limites

Dans Fresh‑2, la lecture continue ne pouvait pas vider la file d'écriture du noyau à distance. Un segment demeuré sans acquittement pendant le blocage peut retarder toutes les requêtes suivantes d'une même connexion ordonnée. L'application n'a pas d'interface ordinaire pour retirer des octets déjà soumis à TCP tout en gardant cette connexion. Ni modification de TCP sur le nœud, ni fermeture et réouverture, ni ajout d'un proxy ne sont employés ici.

Le client ordinaire n'a aucun accès à la carte noyau ni à l'API du cluster. Il ne dispose pas d'une notification instantanée de la révocation. Une copie asynchrone de la révocation pourrait arriver après la mise en file des premiers octets. Fresh‑3 préfère exiger une nouvelle preuve de disponibilité pour chaque opération persistante protégée, sans prévoir le début ou la fin de la révocation.

## Chemin réel

* Les sondes neuves `in_new` et `out_new` sont toujours tentées. Leur réponse acceptée inclut une attestation Ed25519 éphémère liée au run, au sens, au créneau, à l'UID du destinataire, à l'instant de l'envoi, à l'échéance, à la décision applicative et à la génération. Le lanceur récupère les deux clés publiques des processus par leurs journaux. Aucun jeton API ni clé privée n'est donné au client. Les signatures ajoutent des octets et du travail aux deux réponses neuves.
* En entrée, la cible joint la décision et l'ancre effectivement installées. Le client valide la signature applicative, le lien aux UID et au conteneur, la signature d'origine par `fence32.Verify`, le bail, le périmètre et une génération non décroissante. L'identifiant de génération de l'émetteur de la trame persistante entrante reste zéro, comme dans la référence. L'autorisation mesurée est celle de la cible.
* En sortie, le témoin atteste la réception de la requête neuve avec la génération de la cible. La cible contrôle en outre sa décision installée sous le verrou qui sérialise la mise à jour et l'accès au bail local sur CLOCK_BOOTTIME.
* Au début de chaque créneau, l'opération persistante attend au plus jusqu'à l'échéance de ce **même** créneau. Elle ne consomme jamais la preuve d'une autre opération. Sans preuve valide disponible à temps, elle consigne `local_refusal`, zéro octet écrit, avec motif et relevé de socket. Il n'y a pas de seconde tentative. Une permission disponible trop tard ne donne aucun crédit. Les contrôles `control_new` et `control_keep` sont maintenus sans cette condition supplémentaire.
* Une réponse neuve ne présente qu'une observation à un instant donné. Une transition ultérieure entre lecture et écriture est possible. Le lecteur signale les intervalles ambigus, les émissions réelles, les échecs de transport et les éventuelles réponses hors délai. Une écriture précédemment effectuée peut encore provoquer un retard de retransmission. Il n'existe pas de garantie de reprise en 130 ms.

## Rejeu et interprétation

Le lecteur conserve les contrôles du banc scoped sur journal, ancre, identité, horloges, séquences, règles et compteurs. Le seul statut additionnel est un refus local sans envoi sur `in_keep` et `out_keep`. Les preuves Ed25519 applicatives sont recalculées sur les clés observées et reliées à l'état signé de la cible. Les créneaux, ACK et lectures sont joints par numéro. Les numéros omis sur le fil doivent correspondre à des opérations non émises. La conservation des ports, de l'instant d'ouverture et du cookie de socket est contrôlée aux 80 relevés. Une reconnexion n'obtient aucun crédit. L'absence de mesure ou une discordance bloque le rejeu.

* `socket.<flux>.all_slots` distingue les créneaux, refus locaux, écritures complètes, erreurs d'écriture et succès dans le délai. Les quatre premiers champs de comptage obéissent à créneaux = refus locaux + écritures complètes + erreurs d'écriture.
* `socket.<flux>.post` conserve **tous** les créneaux commencés après l'activation du rétablissement, y compris les refus locaux. Le délai de première réponse est mesuré depuis le créneau prévu, sans remise à zéro après vérification de la permission.
* `gate_reasons` distingue une preuve absente, l'absence d'autorisation locale de la cible, la fin de créneau, le bail expiré et un changement de génération. Aucune de ces valeurs ne constitue une attribution réseau. Le champ `stable` ne compte jamais un refus local. Des compteurs par sens n'identifient pas individuellement une requête.
* `complete_wholly_in_denial` désigne uniquement les écritures complètes dont les deux bornes sont dans le refus effectif. Un zéro n'établit aucune protection du trafic TCP sous refus lorsque l'application a suspendu les écritures. `ambiguous_slots` expose les écritures dont l'intervalle depuis l'observation neuve croise une activation.
* Un code de sortie zéro du lecteur valide la cohérence des preuves. Il ne prononce aucun succès automatique sur la disponibilité. Lire les dénominateurs, les délais et `application_rule_violation`.

## Recette

Les dossiers de contexte et de rendu doivent être neufs. L'assemblage est limité au répertoire demandé et au code d'origine authentifié. Le manifeste attendu du contexte Fresh‑3 est `fe47fdb90d0edb63e5af26afa2c760f12ba4846f4fef934d0cb40a6142333964`. Pour les tests Go locaux, un fichier objet vide à l'extérieur du contexte ACR ne sert qu'à satisfaire go:embed et échouerait au contrôle de l'empreinte noyau. Aucun attachement noyau ni trafic de test n'est lancé.

```sh
python3 -I -B test_cooperate.py --go
python3 -I -B context.py "$ctx"
az acr build --registry "$acr" --image trg/d32-fresh:03 --platform linux/amd64 --build-arg "REGISTRY=$registry" "$ctx"
python3 -I -B render.py --node "$node" --run trg32-fresh-u-03 --registry "$registry" --digest "$digest" --out "$dir"
```

Le nom du registre inclut le suffixe .azurecr.io. Utiliser le digest du manifeste effectivement construit. L'autre nom autorisé est `trg32-fresh-a-03`. Exécuter les scripts rendus sous les mêmes contrôles de portée et d'identité que le parent scoped, avec reçu de qualification par nœud, serveurs dédiés et conservation des preuves y compris incomplètes.

```sh
bash run.sh pilot.json leaf.json dry
bash run.sh pilot.json leaf.json execute
python3 -I -B replay.py "$archive" --manifest-sha "$pin" --digest "$digest"
```

Le rejeu lit le répertoire privé après deux sauvegardes identiques et vérifiées. Le retrait relève du script rendu `cleanup.sh` avec les contrôles UID et resourceVersion d'origine. Le test optionnel `python3 -I -B test_cooperate.py --parents "$racine"` relit les deux seuls dossiers Fresh‑2 épinglés pour vérifier la régression et refuse leur reclassement en Fresh‑3.
