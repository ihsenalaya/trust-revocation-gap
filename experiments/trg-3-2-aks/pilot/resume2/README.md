# fresh-2 — lecture continue des réponses TCP persistantes

## Ce que montre le contrôle précédent

`diagnose.py` vérifie le manifeste de l'archive privée du contrôle `trg32-fresh-u-01`, l'image, les preuves signées, les horloges et le rejeu complet de [fresh-1](../reconnect/README.md). Il retrouve la séquence réelle dans chacun des deux sens. Les temps sont exprimés relativement à la borne haute de la réactivation locale, dans le domaine monotone commun du nœud.

| Mesure fresh-1 | Client vers cible | Cible vers témoin |
| --- | ---: | ---: |
| Réceptions après levée de demandes commencées avant la séquence 49 | 32 | 32 |
| Dont émissions entreprises entre retrait et levée locaux | 29 | 29 |
| Acceptations parmi ces 32 anciennes trames | 0 | 0 |
| Lecture du premier message en attente, séquence 17 | +308,597 ms | +105,979 ms |
| Appel d'écriture du premier créneau après levée, séquence 49 | +106,289 ms | +105,864 ms |
| Échéance de la séquence 49 | +235,218 ms | +235,218 ms |
| Lecture de la séquence 49 par le destinataire | +309,487 ms | +107,168 ms |
| Réponses dans les délais après levée | 30/31 | 31/31 |

Dans le sens entrant, la lecture de la trame 49 survient **203,198341 ms** après le début de l'écriture. Son échéance est déjà dépassée de 74,268872 ms. L'admission intervient 3,646 µs plus tard et rejette la trame. Le client observe la réponse 25,208 µs après cette admission. Le témoin persistant indépendant obtient 31 réponses à temps sur 31.

La séquence 17 n'est lue que 890,346 µs avant la séquence 49. Le récepteur TCP traite les octets dans l'ordre. Tant que les octets du début de cette série ne sont pas livrés, accélérer le traitement de la séquence 49 ne suffit pas. Ces journaux situent le retard avant réception applicative. Ils ne distinguent pas avec certitude l'attente de retransmission, l'attente dans les files TCP et un retard d'ordonnancement. La lecture observée ne date pas la réception d'un paquet par le noyau.

## Modification et limite

La variante remplace, uniquement sur les trois flux persistants, la lecture par créneau par un lecteur continu attaché à l'unique socket. Il lit aussi durant les 70 ms qui séparent l'échéance d'un créneau et le suivant. Chaque réponse possède une position réservée à sa séquence. Une réponse ancienne ne bloque pas la lecture de la suivante et ne peut pas valider le créneau courant. Le verdict exige lecture et consommation avant l'échéance d'origine, strictement inférieures à la date planifiée plus 130 ms.

Le nombre de flux, le démarrage, les 80 créneaux espacés de 200 ms, les émissions pendant le refus et le contenu du protocole sont conservés. Une seule écriture par message. Aucun renvoi, aucune trame d'aide, aucun changement de socket, de politique, de réglage réseau, de programme eBPF ou de droits. La sonde associe à chaque écriture ses deux bornes temporelles, la taille et la valeur de retour. Le contrôle `complete_wholly_in_denial` exige une écriture complète dont les deux bornes se trouvent dans le refus local. Le compteur historique `invoked_in_denial` porte sur le début d'émission. Un retour complet atteste l'acceptation locale des octets par le noyau. Seules les preuves au récepteur permettent de conclure à leur livraison et au verdict applicatif.

La lecture continue corrige une discontinuité de mesure des retours. **Elle ne peut pas rétablir à temps l'ordre d'octets retardés en amont.** Le TCP de l'émetteur garde la maîtrise de ses retransmissions. Forcer l'expiration de la socket invaliderait l'essai. Le destinataire ne peut pas acquitter à la place du noyau un préfixe qu'il n'a pas reçu. Aucune hypothèse de reprise immédiate n'entre dans le rejeu. La provenance de la génération reste coopérative comme dans fresh-1.

Une lecture locale de SO_COOKIE et TCP_INFO suit chaque tentative persistante. L'instrument vérifie l'unicité de la socket au cours du flux et la distinction entre les trois sockets émettrices. Il conserve RTO en µs, facteur de recul, retransmissions, données non envoyées, octets acquittés et bornes de prélèvement. Les rapports omettent les identifiants de socket. Les compteurs cumulatifs donnent des variations entre prélèvements. Ils ne suffisent pas à relier une retransmission ou un rejet à une trame particulière. La goroutine de réception, deux lectures de métadonnées et le journal des réponses ajoutent du travail local, sans changement du trafic applicatif prévu.

## Commandes

Depuis ce dossier, utiliser Python 3 avec cryptography pour les relectures. Go 1.27.5 en mode hors ligne requiert le cache des dépendances du parent. Les tests Go utilisent seulement les canaux en mémoire. Un fichier vide éphémère satisfait l'exigence de compilation de la directive embed pour ces tests. Il ne contient pas un programme noyau, n'est jamais chargé et échouerait au contrôle d'empreinte du Dockerfile.

```sh
python3 -I -B diagnose.py "$DOSSIER_FRESH1_VERIFIE"
python3 -I -B test_resume.py --reference "$DOSSIER_FRESH1_VERIFIE"
python3 -I -B test_go.py
python3 -I -B context.py "$CONTEXTE"
az acr build --registry "$REGISTRE" --image "trg/d32-fresh:02" \
  --build-arg "REGISTRY=${REGISTRE}.azurecr.io" "$CONTEXTE"
python3 -I -B render.py --run trg32-fresh-u-02 --node "$NODE" \
  --registry "${REGISTRE}.azurecr.io" --digest "$MANIFEST_AMD64" --out "$DOSSIER"
```

Le contexte neuf compte 12 fichiers. L'empreinte agrégée, par nom relatif trié lexicalement, est `d5651a29f820927f54a5e33d5e480d13467ba4087f2aee2a20ac4993cae843fa`. ACR doit fournir le véritable objet trg31.o de l'image parente sous son empreinte `e793455470ec6a8baab2a9a54322e0d431ffba1bd43eab77895c138e4596b2cd`. Les tests du parent, la vérification des modules et go vet restent obligatoires. L'image du contrôleur demeure inchangée.

Dans le seul environnement de laboratoire autorisé, reprendre la procédure de [qualification de la feuille](../scoped/README.md), les cinq identités d'environnement et le reçu du même nœud et du même démarrage. Contrôler que la référence de plateforme provient de la construction fresh-2 et que les objets du rang sont absents. Utiliser les fichiers privés générés avec `bash run.sh pilot.json leaf.json dry`, puis `bash run.sh pilot.json leaf.json execute`. Préserver les deux copies et les vérifier avant tout retrait.

```sh
python3 -I -B replay.py "$DOSSIER_VERIFIE" --manifest-sha "$SHA_MANIFESTE" --digest "$MANIFEST_AMD64"
```

`socket_observations=verified` signifie que les preuves de socket sont exploitables. Examiner ensuite les écritures, les refus et les succès dans les délais par flux. Les observations incomplètes conduisent à un code 3, sans créditer une absence de données. Le lecteur garde les éventuelles violations applicatives constatées lors du premier rejeu. Ce contrôle indépendant ne modifie aucun essai antérieur et n'établit pas d'attribution exclusive au noyau.
