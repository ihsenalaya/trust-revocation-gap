# C11 · Pourquoi les sessions établies ne reprennent pas

**Le serveur de la sonde ferme les deux sessions persistantes pendant la première révocation.** La fonction [Peer.receive de la sonde 3.1](../../../trg-3-1-ebpf-enforcement/lecture/verifier/probe.py#L60-L92) fixe un délai de quatre secondes pour lire chaque trame. Après une expiration, elle enregistre `socket_end` puis ferme le descripteur. Le [client](../../../trg-3-1-ebpf-enforcement/lecture/verifier/probe.py#L115-L177) continue d’émettre sur la même socket après une expiration de réponse. Dès qu’il détecte la rupture, il enregistre les créneaux suivants comme `closed` sans exécuter de nouvel envoi. Le code `reset` regroupe notamment une fin de lecture sur EOF et une erreur de connexion. Il ne prouve pas l’observation d’un paquet TCP RST.

## Preuves de C11

Contrôle technique Renewal3, 216 s, 4 Hz, 180 ms, huit flux. Relecture de 30 fichiers de capture, 340 messages d’agent signés et 6 912 créneaux. L’empreinte de l’image dans le plan, dans les trois spécifications des Pods et dans les trois statuts du runtime correspond au manifeste `sha256:400c0a1f56cc27a98dad2d3c707a4c48b20d9f74b4618dfa7fda0d1885eabcd1`. Les identités Pod, les IP, le nœud, le démarrage du système, les ports, les jetons de session et les numéros de séquence sont concordants. Aucun de ces conteneurs n’a redémarré dans la capture. L’événement de fin de socket fournit seulement le port distant. Le lecteur exige donc un seul candidat sur tous les émetteurs du même destinataire. Une troisième expiration côté client correspond à une connexion neuve distincte. Elle reste hors des deux lignes ci-dessous.

Les dates sont relatives à l’origine du trafic. Décision initiale de retrait à 9,055256 s, activation signée de 9,766055783 à 9,766067461 s. Décision de réautorisation à 20,069892 s, activation de 20,775031415 à 20,775042242 s. La première période de refus déclarée par l’agent dure donc plus de 11 s. Les dates d’activation décrivent l’état local signé. Les politiques Kubernetes et Cilium restent présentes.

| Sens de la session persistante | Dernière réponse consignée, n° 37 | Fin serveur par expiration | Délai monotone entre les deux journaux | Première rupture détectée par l’émetteur |
|---|---:|---:|---:|---:|
| Client vers cible | 9,251574 s | 13,255027 s | de 4,003452343 à 4,003453064 s | n° 89 à 22,282108 s |
| Cible vers client | 9,252589 s | 13,256019 s | de 4,003430479 à 4,003431230 s | n° 84 à 21,000835 s |

À la réception, les deux gestionnaires sont déjà sortis lors de l’autorisation. Entre la nouvelle activation et le retrait final, en appliquant les bornes du lecteur parent, les deux flux neufs réussissent chacun 505/505 requêtes. Le flux persistant entrant a 0/505 succès, 6 écritures et 499 créneaux fermés. Le sortant a 0/505 succès, 1 écriture et 504 créneaux fermés. Chacun a zéro réception appariée dans cet intervalle. Les quatre flux du témoin ont 3 456/3 456 succès sur l’essai complet. Un créneau fermé n’est pas une tentative réseau effectivement rejetée.

La continuité est **FAIL**. Le verdict global antérieur reste **INCONCLUSIVE**. La fermeture locale suffit à empêcher la reprise de ces deux sessions. Elle ne permet d’attribuer ni la perte initiale au seul agent ni les délais ultérieurs au seul réseau.

## Correction isolée

[context.py](context.py) modifie uniquement le délai d’attente du lecteur après la première trame valide. Le premier échange garde sa limite de quatre secondes. Une session établie peut attendre jusqu’à la fin du créneau d’observation avec la marge terminale préexistante. Les erreurs, les déconnexions, la limite de réponse et l’interdiction de reconnecter une session restent inchangées.

Le contrôle TCP en boucle locale utilise la vraie méthode de réception issue de chaque image. Il suspend explicitement les émissions du seul flux étudié pendant 44 créneaux. Cette pause interdit de conclure à la livraison ou au rejet des données envoyées pendant une révocation. Elle permet de tester l’effet du délai d’inactivité. Les sondes indépendantes maintiennent le témoin, ouvrent deux nouvelles connexions et provoquent une fermeture réelle d’une session distincte. Les interruptions sont enregistrées, y compris les résultats défavorables.

[Fresh-1](../reconnect/README.md) lie les trames à une échéance et à une génération sur des pairs coopératifs. C11 ne transporte pas ces champs. [diagnose.py](diagnose.py) distingue la réception, la production d’un écho, l’arrivée après échec du client et le passage d’une génération de retrait à une génération d’autorisation. Il n’infère aucune exécution métier. La sonde de contrôle ne reçoit aucun accès à la chaîne de décision. Un essai complet avec une autre image de cible exigerait un périmètre signé distinct, puisque le digest de la sonde est aussi celui de l’artefact sous contrôle. Aucun remplacement du périmètre C11 ou C12.

## Rejeu privé hors ligne

```bash
python3 -I -B diagnose.py "$c11" --archive-sha 5e76c4877cdd4b3bec22030a6c8e39818637da48c591ea0d620d95abac47d9f5
```

Le lecteur assemble les fragments, vérifie l’archive et l’extraction intégrales, refait les contrôles de signature et d’identité, vérifie chaque journal, puis compare les fenêtres au reçu du [lecteur parent](../live120/replay_live.py). SHA-256 du manifeste interne de C11 `a1ca72b7660a6169177c127ecf2f304fce5fcb7327cb4a0fb1b6ad4036556dfd`. Ce rejeu local ne constate pas lui-même l’état présent des deux sauvegardes distantes.
