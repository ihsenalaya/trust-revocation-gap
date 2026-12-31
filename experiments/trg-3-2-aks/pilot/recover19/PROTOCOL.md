# C19 et C20 · reprise TCP et contrôle conjoint de génération

L'avenant concerne deux mesures intégrées sur AKS, une sur le nœud de C16 (C19) et une sur celui de C17 et C18 (C20). Le plan conserve la charge Fresh16 sur 216 s, 4 départs/s par flux, les huit flux, les 180 ms, 31 renouvellements attendus par nœud, la fenêtre de reprise de 120 s et les deux retraits. Le contrôleur, l'agent et l'observateur reprennent la logique de C18 avec des images dont les noms autorisés sont limités à C19 et C20. Chaque exécution réserve sa propre identité signée. Les [images et portées antérieures](pins.py) sont épinglées. La sonde de cette variante est `sha256:d6b8c659fea578c2cc87bffd9b1ca43561ff164f6f00b269dde957ccf299d51a`.

## Changement de transport explicite

Sur chacun des deux flux persistants de la cible, la première opération ouvre la voie principale et la deuxième ouvre la réserve. Les deux sockets restent ouvertes. Au retour d'une génération supérieure attestée après un refus, la réserve sert les nouveaux créneaux, pendant que le client lit les anciens échos sur la voie principale. Elle cède la place à la connexion initiale une fois le flux établi, sans requête en attente, sans octet ni segment en attente côté émetteur. Chaque créneau donne lieu à une seule tentative. Les témoins et les connexions neuves gardent le comportement initial.

Cette variante ajoute une socket par sens et des lectures de contrôle. Elle ne prétend pas faire passer des octets devant d'autres sur une même connexion TCP. Un retour à la première socket exige un succès observé après utilisation de la réserve, avec identifiants de connexion, port et jeton serveur inchangés pour chaque voie. Les relevés TCP_INFO et TIOCOUTQ échantillonnent la file locale, les retransmissions et le délai du temporisateur. Ils ne constituent pas une capture de paquets.

## Ancienne génération encore valide

Lors de la première rotation admissible entre deux autorisations successives, la sonde joint à une opération légitime un contrôle distinct portant la génération précédente. Cette paire partage la même trame et le même départ. Les deux clés de rejeu sont distinctes. Les reçus signés sont vérifiés sur l'émetteur, le destinataire et au rejeu. Aucun bail ancien n'est réinstallé. Le verdict favorable exige deux baux encore valides sur les deux horloges, une ancienneté commune strictement inférieure à 180 ms, aucune duplication, un refus pour génération obsolète sans incrément, puis une acceptation courante et un seul incrément. Le compteur est local à l'application de test. L'authentification concerne les reçus de l'agent.

Le test de rotation est distinct de la livraison d'opérations en attente après un retrait réseau réel. Le défi supplémentaire ne gonfle ni le nombre de départs ni les réussites des opérations ordinaires.

## Critères et lecture

- Conserver les échecs de continuité, même avec 100 % des opérations encore éligibles acceptées. Distinguer une échéance de message d'une expiration de bail. Vérifier les témoins, l'absence de Pending, les renouvellements et les délais de retrait depuis la décision.
- Vérifier les signatures et les deux copies des archives avant la projection. Le lecteur de transport conserve les contrôles de temps et d'identité, avec deux liaisons fixes autorisées sur chaque flux cible persistant. Le lecteur applicatif recalcule les comptes et les délais indépendamment du statut du contrôleur.
- Comparer les temps CPU client et cible ensemble sur les 216 s et les opérations sur les créneaux de reprise de 120 s. Une observation par nœud et par version ne permet pas d'isoler le coût de chaque changement. C18 fournit un contraste additionnel sur B. Les 88 et les 420 résultats demeurent intacts.

Depuis la racine de l'expérience, avec Python, cryptography, Bash et jq, les tests hors ligne sont reproductibles ainsi.

```sh
set -eu
for t in app/test_live.py app/test_transport.py audit/test_lanes.py audit/test_review19.py audit/test_audit.py
do
  python3 -I -B "pilot/recover19/$t"
done
```

Le [constructeur de la sonde](app/build.py) assemble le contexte à partir de la version gelée. Le [lecteur des opérations](audit/review19.py) accepte le numéro de l'essai, avec `--run` sur les données privées ou sans cette option pour la projection publique.

## Incident avant mesure et rectification

La première préparation de C19 a conservé les images de service limitées à C18. Au démarrage, le webhook a quitté au code 2 avec `panic: unbound journal`, le lanceur au code 1. Le journal de décision était au bootstrap, aucune cible n'avait démarré, aucun agent n'était attaché et aucun trafic n'avait commencé. Le préfixe initial et l'archive de démarrage ont été préservés séparément. La suspension de la source et du webhook a été suivie du rétablissement des six modèles et du retrait des vingt objets RBAC temporaires vérifiés.

La [construction corrigée](app/build_roles.py) reprend les fichiers de Fresh16, les modifications de cohérence de C18 et deux identifiants strictement liés aux noms de ressource correspondants. Même sonde, mêmes objets réservés et mêmes autorités. Les images du contrôleur et du webhook, de l'agent et de l'observateur ont changé. La lecture des UID, la vérification des octets de la réservation et la validation d'un nouveau préfixe précèdent la première exécution de mesure. Ce changement de configuration n'est ni un essai supplémentaire ni une modification de seuil.

| Pièce de C19 | SHA-256 |
|---|---|
| Préfixe de démarrage initial | `d2764c888254a55656d0e173ed85af3c51f9d4e4b56fcfe7259bd5f7fe4e6efe` |
| Archive d'incident | `5d282210c7943628b15b6414fdee3206537e79a5f8123dc7dfb7148f8f4be5cd` |
| Nouveau préfixe | `ec21be11746624e40020cb6b4b5c51a39e9fb7853758f2f5afe561d118fa8d6d` |
