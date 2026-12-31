# Renewal3 pour les deux nœuds du pilote C

Ce dossier ajoute une variante au contrôleur et à l'agent. Les scripts préparent les contextes localement et ne lancent aucun déploiement. Les [observations de C09](../renewal120/causes/README.md) motivent cette variante. Elles ne démontrent pas son efficacité.

## Mécanisme

1. Après un cycle réussi du contrôleur C, le prochain cycle vise la prochaine seconde UTC entière. L'attente reste inférieure ou égale à la seconde d'origine. Le premier cycle reste immédiat. Les erreurs gardent leur temporisation d'origine. L'agent observe immédiatement puis vise 650 ms après le top UTC, au rythme monotone d'une seconde. Les deux processus s'exécutent sur le même nœud. Le décalage donne une marge aux écritures successives. Il ne rend pas les écritures Kubernetes atomiques. Une API lente, un réveil retardé ou un saut d'horloge peuvent faire coïncider les accès.
2. `continuous32` permet d'omettre une seule écriture intermédiaire `pending` lors d'une progression TRUSTED vers TRUSTED. Il exige l'ancien journal authentifié, l'ancre et la décision appliquée identiques, la même liaison et clé, une preuve plus récente et une condition ATA appliquée à la génération antérieure. Le CAS signé, l'ancre, la réconciliation complète, la confirmation du journal, la publication finale et la condition ATA subsistent. Toute mutation de politique conserve son propre passage en attente. L'amorçage, la réautorisation après retrait et le retrait conservent le chemin antérieur. **Une vieille publication isolée ne constitue jamais une permission pour la génération suivante.**
3. Si la lecture a franchi une publication, `ahead32` reconnaît un seul cas supplémentaire de `channel_mixed`. Le premier journal signé et la décision appliquée doivent concorder exactement avec la preuve de la génération courante. L'ancre lue ensuite doit décrire son successeur immédiat TRUSTED sur les mêmes identités, avec preuve temporellement recevable et clé inchangée. L'indice issu de l'ancre ne donne aucune autorité. La réconciliation invalide ferme d'abord le grant, relit la carte, contrôle les liens et émet un reçu signé. L'unique reprise éventuelle suit les bornes existantes de Renewal2. Les deux lectures du journal signé doivent alors authentifier exactement le successeur annoncé et l'intégralité des contrôles de la nouvelle autorisation doit réussir. Tout doute maintient la fermeture. Le rejet générique `channel_fence` reste non réessayable.
4. Le code ELF, la durée des baux, la réserve de 5 ms, la protection durable contre le rejeu, les identités de la cible, les droits et les protocoles de sonde restent ceux de chaque parent. Les anciens journaux ne sont ni remplacés ni réinitialisés. La vérification à chaque observation ne garantit pas un retrait instantané entre deux observations. Les chances de collision et les coûts doivent être mesurés. Une écriture intermédiaire est économisée par renouvellement éligible. Le contrôleur peut en contrepartie effectuer davantage de cycles par minute. La reprise éventuelle coûte jusqu'à un cycle complet supplémentaire.

## Reproduction du build

Le répertoire privé des parents doit contenir les quatre contextes originaux intacts sous `acr-pilot32-v2/control`, `acr-ag32renewal`, `acr-second/control` et `acr-second/agent`. Les empreintes attendues sont dans `renewal3.py`. Les fichiers `verify.py`, `split.sh` et `split_test.go` servent uniquement à la vérification hors image.

Depuis ce dossier, avec un répertoire de destination neuf et un environnement Linux amd64 Go 1.27.5, Clang 15, compilateur C et cache Go préparé, exécuter les commandes suivantes.

```sh
set -eu
export GOPROXY=off GOSUMDB=off GOWORK=off GOTOOLCHAIN=local
python3 -I -B renewal3.py --root "$PARENTS" --out "$CONTEXTS"
python3 -I -B verify.py "$CONTEXTS" --parents "$PARENTS"
mkdir "$BUILDS"
for side in A B; do
  for role in control agent; do
    dest="$BUILDS/$side-$role"
    cp -R "$CONTEXTS/$side/$role" "$dest"
    (cd "$dest" && bash compile.sh "$role" "$PWD/out")
  done
done
bash split.sh "$BUILDS"
python3 -I -B verify.py "$CONTEXTS" --parents "$PARENTS" --builds "$BUILDS"
```

`CLANG` doit être exporté et désigner le compilateur 15 avec cible BPF. Utiliser des chemins absolus pour les trois dossiers. Les contrôles des 4 contextes et les SHA-256 des exécutables locaux sont dans [verify.py](verify.py). La valeur d'un contexte est le SHA-256 de la liste de ses fichiers triés par chemin POSIX, une ligne par fichier composée de son empreinte en hexadécimal, deux espaces, le chemin relatif et LF. Elle est distincte du digest OCI produit par le registre.

Chaque dossier `A/control`, `A/agent`, `B/control`, `B/agent` est un contexte ACR autonome avec Dockerfile racine. Conserver le chemin de commande `/operator32` du contrôleur et `/trg-agent` de l'agent. A conserve les noms d'origine et B les noms suffixés `-b`. La commande par défaut de l'image de contrôle est `/admission32`, il faut garder la commande explicite du Pod contrôleur. L'image d'admission et celle de la source en service restent inchangées.

## Contrôles effectués hors cluster

Les quatre compilations ont réussi, y compris les régressions 3.1 des modules de contrôle, les tests 3.2 des signatures et des conflits, le contrôle C natif, les tests Go de l'agent et `go vet` de l'agent. `split.sh` ajoute en mémoire au test Go le scénario de publication scindée sous horloge courante. Les deux modules agent ont passé quatre répétitions avec détection des courses, dont refus de preuve discordante, conservation du plancher, expiration, retrait et absence d'autorisation sur une lecture unique. L'ELF local conserve le SHA-256 `abfe0b7aee64615a2690bf2594a6d01154a73f0bfece7e07e722d4e0f72cd95c`.

Les scénarios de régression utilisent des clients de test et des signatures générées pour les tests. Les compilations et tests logiciels ne constituent pas une mesure de trafic ou d'application sur AKS.
