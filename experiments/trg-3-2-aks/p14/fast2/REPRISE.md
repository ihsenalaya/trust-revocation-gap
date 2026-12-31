# Contrôle de synchronie avant une éventuelle reprise de Fast02

La tentative v32fast02 reste invalide au stade de l'horloge. Une discordance de l'UTC entre machines peut persister malgré une excellente stabilité UTC–monotone à l'intérieur de chaque machine. Cette tentative ne donne aucune durée d'application. Les lecteurs, preuves et verdicts des tentatives antérieures demeurent inchangés.

Le mécanisme de base accepte un identifiant de reprise. Fast02 exige en plus un identifiant unique sans prédécesseur. Le lecteur distinct fast3.py réserve v32fast03 à l'incident technique précis de v32fast02. Il conserve l'image dd39, le binaire, les sept scripts embarqués, le profil p4-b01-default, la grâce de 30 s et les seuils précédents. Il n'y a pas de nouvelle compilation.

## Ordre des contrôles

1. Vérifier les deux copies Fast02 par `fast3.predecessor(*args_v32fast02)`, avec le même tuple que pour `fast2.verify`. Vérifier ainsi les empreintes des octets d'origine, l'erreur de phase, les relevés locaux et l'absence de mesure. Le script ne télécharge rien.
2. Sur les deux mêmes nœuds, générer une seule observation par la commande ci-dessous. Le fichier produit est un script Bash privé pour le lanceur autorisé. Il contient les noms privés des nœuds et de l'image. Le générateur Python n'exécute aucune action distante.

```sh
python3 -I -B clockcheck.py --registry "$REGISTRY" --nodes "$N0" "$N1" > check.sh
```

3. L'observation utilise deux Pods temporaires et deux NetworkPolicies portant les noms v32fast02-clock-target et v32fast02-clock-probe dans trg31-hc-u. Le compte workload n'a pas de jeton projeté. Aucun volume, accès hôte, privilège, Service, ATA ou déploiement n'est requis. Les deux Pods utilisent le runtime Python hc-pilot par digest. Ils ne tentent aucun réglage d'heure. Les seules requêtes applicatives vont de probe à target par IPv4 interne, port 8079. Les politiques n'ajoutent aucune autorisation générale. Les transports TCP sont ouverts avant chaque borne gauche, comme pour le contrôle P14. Toutes les mesures sont conservées dans l'ordre.
4. Capturer la ligne CLOCK32, décoder strictement le Base64 en octets JSON et sauvegarder le résultat dans les deux dépôts privés. Ne pas reformater les grands entiers nanosecondes via un outil flottant. Relire les deux copies séparément. `clockcheck.review(raw1,raw2)` vérifie les empreintes d'identités et les 12 échanges, et renvoie les deux bornes ainsi que les amplitudes locales. Un incident d'exécution ou une preuve incomplète interdit la reprise.
5. Les valeurs transmises sont des triplets monotone, UTC, monotone. Pour chaque séquence, la réception côté serveur doit être encadrée par les deux lectures client après prise en compte du décalage. L'intervalle commun en ns est [max(UTC serveur − UTC fin), min(UTC serveur − UTC début)]. Les deux bornes doivent rester dans [−5 000 000, +5 000 000], ordonnées, avec une amplitude locale UTC–monotone de chaque hôte au plus égale à 5 000 000 ns. Le sens du décalage peut changer selon le choix du serveur. Aucun échange n'est retiré.
6. Seulement après relecture des deux copies, `clockcheck.cleanup(raw1,raw2)` produit le retrait borné aux quatre objets. Le script contrôle noms, labels et empreintes des UID, exige des Pods terminés et envoie les suppressions sous préconditions UID et version courante. Il ne supprime pas le journal Fast02. Toute absence ou incohérence arrête le nettoyage.

**Arrêter l'expérience si la synchronie n'est pas établie.** Le diagnostic direct ne passe pas par un Service. Il ne démontre ni l'absence de dérive ultérieure ni la validité d'une future qualification P14. Il ne remplace jamais les 481 mesures à 250 ms, les deux séries de 12 échanges avec le collecteur et les contrôles continus.

## Reprise unique si la synchronie est rétablie

Utiliser l'interface de fast2.py avec `fast3.py`, les mêmes paramètres, `--attempt v32fast03 --retry-of v32fast02 --clock-proof "$CLOCK_JSON"`. CLOCK_JSON désigne exactement les octets décodés et relus. Le rendu rejette une preuve hors seuil ou portant sur d'autres nœuds. L'entrée du collecteur lie la preuve à son empreinte et aux empreintes antérieures. Le journal de décision et le chemin p1432/v32fast03 sont neufs. Le rejeu contrôle de nouveau les valeurs et la filiation. Les fonctions verify, receipt, cleanup et unpack reprennent les signatures antérieures. La projection optionnelle est disponible par `fast3.profile().project(fast3,args,rapport)`. Le remplacement de la preuve par un exemple logiciel est exclu. Seule la relecture des deux dépôts et du journal de lancement apporte la preuve de provenance du contrôle.

```sh
python3 -I -B test_fast2.py --aks-root "$AKS_ROOT"
python3 -I -B test_fast3.py --aks-root "$AKS_ROOT"
```

Les tests couvrent les bornes, le refus de l'intervalle observé, les échantillons manquants et contradictoires, les identités, le rendu et le rejeu hors cluster. L'échange HTTP logiciel se déroule sur des sockets reliées en mémoire. Il ne fournit aucune mesure du laboratoire.
