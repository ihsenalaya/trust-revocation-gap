# Audit de continuité HTTPS Blue–Green

Ce complément exploite les événements effectivement écrits par [le banc parent](https://github.com/ihsenalaya/trust-revocation-gap/tree/19d3b7bb60a951c29bf20e89963715da3588b602/experiments/trg-3-1-ingressnightmare-blue-green/traffic). Il ne lit aucun résumé du contrôleur et ne lance aucun trafic. Le [rejeu d’origine](https://github.com/ihsenalaya/trust-revocation-gap/blob/19d3b7bb60a951c29bf20e89963715da3588b602/experiments/trg-3-1-ingressnightmare-blue-green/traffic/verify.py) reste obligatoire pour valider la charge, les corps, les relais, les accusés et la chronologie locale. Le script vérifie ses octets avant import en mémoire.

## Ce qui manquait

Un ordinal de connexion conservé côté répartiteur peut être accompagné d’un port client différent lors d’une utilisation ultérieure. Le rejeu d’origine compare les deux ports de chaque requête, mais ne relie pas les ports successifs du même ordinal. Une corruption cohérente au sein d’une requête peut donc lui échapper. L’audit associe ordinal du serveur, port client et version TLS sur chacune des quatre voies conservées. Un changement d’ordinal ou une deuxième connexion observée sur la voie établit une rupture. Une variation du port sur un ordinal présenté comme identique rend la preuve contradictoire. Une réutilisation tardive d’un port éphémère sur une connexion neuve n’est pas à elle seule une rupture.

L’audit exige aussi la trace de connexion de chaque témoin et l’absence de réemploi d’une connexion locale entre proxy, relai et application. Il vérifie la première émission avant de juger les doublons. Une nouvelle émission du même numéro ne remplace jamais un refus. Le choix de couleur est ordonné selon la séquence du répartiteur. La fin d’un flux Blue admis avant bascule peut être postérieure à la première admission Green.

## Entrées et commandes Azure

L’empreinte en argument doit être fournie par le superviseur à partir du registre conservé séparément. Une empreinte recalculée seulement depuis les fichiers à auditer ne prouve pas l’origine. Les entrées sont les journaux JSONL non compressés, tels qu’écrits par le banc. Le résultat est `continuity.json` dans un dossier à créer. La sortie standard est limitée au verdict.

```sh
python3 -I -B -S bgimage/analysis/continuity.py suite "$OUT" "$SEQUENCE_SHA256" "$NEW" \
    --verifier "$PARENT/traffic/verify.py"
python3 -I -B -S bgimage/analysis/continuity.py switch "$OUT/logs/switch" "$PINS_SHA256" "$NEW_SWITCH" \
    --verifier "$PARENT/traffic/verify.py"
```

Le mode `suite` lit `sequence.jsonl` et les quatre dossiers `logs/blue`, `logs/green`, `logs/fault`, `logs/switch`. Il vérifie l’ordre fixé, les événements de début, fin et rejeu, la diversité des identifiants de session et les empreintes des fichiers `pins.json`. Les autres modes acceptent un dossier individuel, l’empreinte de son `pins.json` et son nom de condition comme premier argument. Le contrôle individuel porte sur la première requête de chaque numéro observable. Seul le registre de suite permet de contrôler l’absence de deuxième exécution de la condition dans ce registre. Les clés TLS du dossier privé ne sont ni ouvertes ni requises.

| Code | Verdict | Portée |
|---|---|---|
| 0 | PASS | Preuves locales complètes et contrôles satisfaits. Pour fault, l’erreur W004 demeure une erreur observée et sa détection est obligatoire. |
| 1 | FAIL | Violation établie sur les preuves authentifiées, même en présence d’une autre lacune. |
| 2 | INCONCLUSIVE | Empreinte absente ou divergente, journaux insuffisants ou contradictoires, périmètre non couvert, vérifieur ou dossier de sortie inutilisable. |

Un échec de transport, de contenu ou de délai explicite sur une première tentative scellée ne disparaît pas si un autre journal est perdu. Une empreinte externe invalide interdit en revanche de tirer une conclusion de son contenu. Une chaîne rompue laisse au plus son préfixe exploitable lorsqu’un fichier complet a bien été épinglé. Une absence d’événement ne constitue pas un refus réseau. Les diagnostics de lancement et de routage restent distincts des causes d’échec du client.

## Dénominateurs et comparaison

Sur chaque condition de 110 s, il y a 220 numéros principaux sur connexions neuves, 220 appels sur quatre voies conservées, 110 témoins et un flux long de 49 battements. Le contrôle de 10 s compte 40 appels principaux et 10 témoins. Le seuil de 50 ms s’applique au départ planifié, à la distribution et à l’émission enregistrée. Le délai de 1 s porte sur la réponse complète, ou les premiers en-têtes pour le flux long. Les pauses de ce flux sont aussi limitées à 1 s. Les intervalles entre réponses réussies supérieurs à 500 ms sont descriptifs. Le seuil des sondes de sécurité ne devient pas un nouveau SLA HTTP.

Le champ `paired` compare séparément chaque référence stable à la bascule pour le même numéro, le même type et la même échéance relative. `new_failures` énumère les pertes constatées d’un succès de référence à un échec de première tentative. `not_both_ok_or_missing` garde les paires non utilisables. Une liste de pertes vide ne démontre la continuité observée que si les conditions sont recevables et tous les numéros appariés avec succès. Les quantiles de `paired_delta_ns` sont les différences individuelles bascule moins référence parmi les succès communs. Aucun seuil de non-infériorité des latences n’est inventé. Ces comparaisons descriptives sur un banc local ne constituent ni une inférence par blocs ni une comparaison E contre R.

## Sorties de Pods seules

L’image actuelle exécute uniquement `stable` et `backend`. Un export privé déjà scellé peut regrouper leurs sorties JSONL natives sous `stable.jsonl` et `backend.jsonl`, sans préfixes de terminal ou d’horloge. Ajouter un `plan.json` du superviseur contenant le véritable `run`, `scope=kubernetes-services`, `mode`, `start_ns` et `duration_s`, puis le dictionnaire `pins.json` des empreintes SHA-256 de ces trois fichiers. Ne pas reconstituer des événements absents. Utiliser uniquement le mode individuel. Les numéros et la séquence de choix de couleur sont exploitables, avec les erreurs observées par serveur. Les horloges monotones de nœuds distincts ne sont jamais soustraites. Les seuls journaux de serveurs ne prouvent ni le succès de réception chez le client, ni la couleur Ingress effectivement traversée, ni les identités runtime. Aucune conclusion favorable Kubernetes n’est possible par cette voie.

## Recette logicielle ACR

Utiliser le seul sous-dossier `bgimage/analysis` comme contexte Linux amd64 dans le canal Azure déjà autorisé. Le Dockerfile standard télécharge seulement trois modules publics, contrôle leurs SHA-256 selon [le manifeste parent](https://github.com/ihsenalaya/trust-revocation-gap/blob/19d3b7bb60a951c29bf20e89963715da3588b602/experiments/trg-3-1-ingressnightmare-blue-green/plans/local.sha256), lance huit tests sans socket et produit une image de rejeu non privilégiée. L’étage final ne contient aucun générateur. Une construction de vérification peut utiliser `--no-push`. Il faut d’abord vérifier l’autorisation, les coûts et le canal du contexte de construction. Aucune donnée d’expérience n’entre dans la construction.

Si les trois modules sont déjà vérifiés et placés dans `/opt/parent`, exécuter dans le job Linux existant.

```sh
python3 -I -B -S bgimage/analysis/test_continuity.py -v
```

Les tests utilisent l’ordonnanceur et le journal réels sur des événements logiciels en répertoire éphémère, sans serveur ni acquisition. Deux contre-exemples exigent explicitement que le rejeu historique reste favorable alors que ce complément retient une lacune. Les autres contrôlent un échec conservé malgré une seconde tentative et une perte, une reconnexion, une empreinte erronée, les limites des seuls Pods, une admission Blue tardive et la comparaison de la suite. Ils n’ajoutent aucun essai à la matrice.
