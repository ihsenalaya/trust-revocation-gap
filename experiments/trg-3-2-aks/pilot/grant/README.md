# Fresh-4. Conservation de l’autorisation explicite jusqu’à l’acquittement

## Incident Fresh-3 et périmètre

Le pilote U03 est resté à l’étape de restauration. Le refus du contrôleur demeure un résultat du pilote original. Le diagnostic rapproche les intentions de la source, les engagements signés du contrôleur et la chronologie des lectures. Le pilote U03 exige son manifeste privé et le reçu du conducteur vérifiés par rapport aux copies indépendantes. Les deux journaux ont des rôles différents. La commande explicite écrit dans le reçu du conducteur, les renouvellements périodiques dans le journal du serveur.

```sh
python3 -B diagnose03.py "$RAW_U03" --manifest-sha "$MANIFEST_U03" \
    --driver "$DRIVER_U03" --driver-sha "$DRIVER_SHA_U03"
```

La projection locale retrouve cinq engagements signés du contrôleur et sept erreurs de reprise. Après le retrait, les empreintes des déclarations publiées correspondent successivement à une autorisation explicite puis à un renouvellement. Les deux sorties de publication sont séparées de 139 404 748 ns. Aucune lecture de la source n’est consignée dans cet intervalle. Cet écart concerne les horodatages des journaux, sans prétendre mesurer les instants exacts des renommages atomiques. La signature de la déclaration jamais lue ne figure pas dans ces traces. La reconstruction de son empreinte ne peut pas la remplacer.

Dans la source historique, le renouvellement périodique vérifie que le document précédent était signé, marqué trusted et suffisamment récent. Il peut donc remplacer le document d’autorisation avant sa prise en compte. Le contrôleur exige explicitement une intention grant pour lever une révocation. Il refuse à juste titre la seule intention renew dans cet état. La correction porte sur la source du laboratoire.

## Intervention

* Le signataire attend, sous son verrou de publication existant, un acquittement de la version courante avant de substituer un renouvellement à un grant. Sans reçu, le tick retourne sans remplacer le fichier latest. Les retraits restent immédiats et la source conserve le délai de renouvellement de quatre secondes et la garde de huit secondes.
* Le pilote utilise la double lecture existante du journal et du canal, puis remet au signataire la projection signée par entrée standard. Le signataire vérifie le journal Ed25519, le périmètre, la version, les UID, l’empreinte de la déclaration exacte, la date d’émission, la fraîcheur, la correspondance avec l’ancre et le canal appliqué. La signature porte sur le document du journal. Les métadonnées et le statut opérationnel du canal proviennent des lectures du pilote.
* Un ancien reçu est inutilisable pour le grant suivant. La réouverture ne prolonge ni l’échéance signée ni le bail local. La commande d’acquittement de restauration suit la transmission de la décision à la cible. Aucun accès API, montage ou rôle supplémentaire pour le signataire. Le contrôleur et les seuils de trafic restent inchangés. Pour la sonde, seule la validation du nom de la tentative passe de 03 à 04.
* Le reçu est une confirmation d’application déclarée par le canal. Le retour effectif des échanges relève des mesures des sondes indépendantes. Dans le cas d’une perte durable d’acquittement ou d’une lecture postérieure à la fenêtre admise, le renouvellement est retenu et le bail expire normalement. Il faut conserver l’échec.

## Construction et vérification

Utiliser Python avec cryptography pour les lecteurs, Go 1.27.5 sur Linux pour les tests locaux et deux répertoires de construction privés neufs.

```sh
python3 -B test_grant.py --go
python3 -I -B context.py "$SIGNER_CONTEXT"
python3 -I -B probe.py "$PROBE_CONTEXT"
```

La première image utilise le dépôt privé trg/d32-grant sans argument de construction. Son manifeste de sources a l’empreinte 79c8ed85fa8c271777e3cedfa335a34a35ea7e3182bdc61739044027334eb282. Le signataire ne contient que les sous-commandes signer, issue et ack. Le contrôleur reste issu de trg/d32-control. La seconde image utilise trg/d32-fresh et le même argument REGISTRY que Fresh-3. L’empreinte de son inventaire est 1b05c34b43834741d3a4b94b388d808d5112e41b6bf768fbb7279bc228a0d396. Ces identifiants de sources sont distincts des digests des images.

Le test Go supplémentaire utilise un état temporaire et des clés éphémères pour reproduire des ticks entre publication et acquittement, avec retrait et nouvelle autorisation. Il ne fait aucun appel au cluster ni au noyau eBPF. Comme en Fresh-3, les tests locaux de sonde réservent un fichier vide uniquement pour la compilation de l’embarquement. Le Dockerfile vérifie le véritable objet ELF de la sonde avant construction.

```sh
python3 -I -B render.py --run "$RUN" --node "$NODE" --registry "$REGISTRY" \
    --digest "$PROBE_DIGEST" --signer "$SIGNER_DIGEST" --out "$NEW_PRIVATE_DIR"
```

Le rendu convient uniquement à trg32-fresh-u-04 ou trg32-fresh-a-04. Employer le lanceur privé compatible avec Fresh-3, la preuve de qualification leaf.json vérifiée et les mêmes contrôles de portée. Les scripts générés utilisent les arguments run.sh pilot.json leaf.json dry puis run.sh pilot.json leaf.json execute. Chaque essai doit avoir sa propre archive, y compris si l’acquittement échoue. Le nettoyage ciblé exige les deux sauvegardes relues avant retrait.

```sh
python3 -B replay.py "$PRIVATE_VERIFIED_FOLDER" --manifest-sha "$REVIEWED_SHA" \
    --digest "$PROBE_DIGEST" --signer "$SIGNER_DIGEST"
```

Le lecteur reprend les vérifications Fresh-3, adapte le digest pour le seul rôle source et vérifie les deux autorisations explicites dans le journal du contrôleur. Il compare le rendu complet recalculé aux données sauvegardées. Il ne qualifie ni l'admission Kubernetes ni l'attribution exclusive à un filtre réseau. Une interruption ou un témoin manquant reste visible dans les preuves. Les propriétés de la sonde coopérative ne s’étendent pas à un client non coopératif.
