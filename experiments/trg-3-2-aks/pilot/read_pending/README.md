# Rejeu local de l’attente de renouvellement

Le contrôle porte sur deux pilotes distincts C06 et C07. Chaque pilote est intra-nœud. Le second inverse les listes des nœuds, de leurs UID et de leurs démarrages. Les horloges monotones des deux machines ne sont jamais soustraites. Les preuves sont privées. Le lecteur ne contacte aucun service et n’écrit aucun fichier.

## Sources et liaison

Le lancement attend une racine privée contenant les dossiers de rendu trg32-pilot-c-04-run à trg32-pilot-c-07-run selon le rang demandé. Conserver les répertoires de rendu, le journal de départ, les projections log-drive et les archives reassembled. Fournir l’empreinte du fichier SHA256SUMS dans la capture, après vérification des deux copies du transport.

Le lecteur vérifie les empreintes des lecteurs parents. Il exécute sans modification inspect_c05.py et recovery_c05_verify.py sur les données historiques. La dernière génération de C05 doit être 162, en retrait. La lecture complémentaire doit reproduire les résultats C05, y compris les résultats défavorables. Les fichiers sources et les résultats antérieurs restent intacts.

Pour chaque nouvelle acquisition, le lecteur confronte le préfixe au dernier journal de la précédente, octets du record, signature Ed25519, UID et resourceVersion compris. Il exige la même portée signée, les objets initiaux et le même ordre de nœuds pour C06. C07 exige leur permutation. Le journal de décision conserve son identifiant de portée. Les messages des sondes, le plan et la chaîne signée de l’agent portent l’identifiant propre à chaque acquisition. Aucun nouvel UID cible ne peut être repris dans la liste des anciens. Les conditions précédentes de contrôle du noyau et de transport sont réutilisées sur les mêmes fenêtres.

L’adaptateur en mémoire est limité aux fonctions épinglées du lecteur C05. Il remplace l’hypothèse descriptive d’une unique attente par une lecture de zéro, une ou plusieurs attentes. Il accepte qu’aucun premier refus ne soit observable et inscrit une valeur manquante. Il sépare le résultat du projecteur historique 3.1, qui attend un journal de décisions depuis la génération 1, de la continuité du journal 3.2 analysé depuis son préfixe signé. Il n’exécute aucun code provenant des archives.

## Commandes

Depuis ce dossier, utiliser Python 3.10 ou plus récent avec cryptography. Le mode isolé est possible si la bibliothèque est installée dans l’environnement de Python. Les commandes PowerShell suivantes autorisent l’installation déjà présente au niveau utilisateur.

```powershell
python -B test_pending.py --work "$work"
python -B replay.py "$work" C05 --manifest-sha 04d37f089a56d2cfa50ba55851beb727a154bd762aee1aa6bac94283ef8d648c
python -B replay.py "$work" C06 --manifest-sha "$manifest06"
python -B replay.py "$work" C07 --manifest-sha "$manifest07" --c06-sha "$manifest06"
```

Le code 0 désigne un rejeu effectué. Le verdict scientifique se lit séparément. Le code 3 indique une preuve absente ou divergente. Un diagnostic de rejet ne constitue pas un résultat scientifique et ne remplace jamais une violation établie par ailleurs. Les contrôles logiciels hors archives ne constituent pas des essais réseau.

## Interprétation

Chaque attente commence au premier reçu signé de refus Pending. Une réouverture n’est appariée qu’à la même génération, avec le même record, la même preuve et les mêmes échéances UTC et locale. La borne basse de la durée est le début de la mise à jour de réouverture moins la fin de la mise à jour de refus. La borne haute est la fin de la mise à jour de réouverture moins le début de la mise à jour de refus. Chaque observation remplacée ou censurée reste distincte. L’absence de reçu Pending n’établit aucune durée nulle.

Pour chaque épisode complètement inclus dans la fenêtre avant la révocation, la ventilation par sens et type TCP distingue les opérations entièrement avant, pendant et après l’attente. La colonne issued_during_closure compte les tentatives initiées pendant l’attente, y compris celles qui se terminent plus tard. Les bords conservent la réserve temporelle de 5 ms. Les résultats par épisode peuvent se chevaucher et ne se somment pas. Le tableau transport.flows couvre la fenêtre complète, les deux sens et les deux types de connexion vers la cible et le témoin. Une écriture locale ne démontre pas la réception. Le compteur ok représente les échanges aboutis dans le délai. Les différences des compteurs noyau portent sur les instants de relevé des deux reçus, et non sur les opérations individuelles.

Une reprise dans la même génération n’identifie pas la branche de code ayant déclenché la nouvelle lecture. Une baisse de durée isolée ne démontre pas une réduction générale de l’indisponibilité. Les autres politiques actives limitent l’attribution des pertes de trafic. La disposition des pins et le retrait des droits font l’objet de reçus distincts. Aucune clôture de cgroup ne peut être déduite d’un reçu de capture.
