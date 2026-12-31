# Fermeture de C16 et C17

Les deux pilotes ont quitté leur fenêtre d'acquisition avant le retrait des droits. Les journaux, les captures et les préfixes demeurent conservés. Le retrait natif des objets eBPF est **non certifié**. La lecture de contrôle du cgroup renvoie `errno=2` après la mise à zéro des producteurs. Les inventaires suivants attestent la rétention des six objets propres à la cible. Ils ne prouvent pas que le cgroup a été libéré ni que le filtre est toujours attaché. Aucun détachement forcé.

| Pièce vérifiée sur deux copies | C16 | C17 |
|---|---|---|
| Capture | `7dd8588979c900396a900d4b3fd220fe23de4d7d88a4f0ade6bd584fc61b05bc` | `6849e3907e5e82fb19758a6cb1548c8b10742fc400170cb30461d1ea6db5f555` |
| Instantané | `3bd700e482cd5fea510a255ce5c05088c02cc7f8d29a54ddc036426bc9c328d2` | `1921356c233ec332fc8a0dba3e10e988db99c9c03380009cd73ec46958eae713` |
| Premier inventaire | `dfd6cd0305c785d108175bbf2d39d67d7d9f398f7f04bbdce4a69f8ae11b6dc4` | `20b280b6dfa9bf27440a5d4235445dae393c4265a1b8e188036daf45b5a88f95` |
| Effacement du permis | `bffe44c8df76a3ed553511f28b343363556e0035dedbc60f8104e9c77291a0d5` | `2b26ca416f127c851b1bcb900a9e7589ef83b686d0224245cbd74a59f3b11158` |

### Incident après C17

Le conteneur de maintenance a atteint sa limite et s'est terminé au code 143, sans redémarrage, après l'effacement attesté du permis. L'étape suivante avait déjà vérifié puis retiré le Pod de lecture avant de tenter une seconde fois l'effacement. La tentative de reprise a correctement refusé l'absence de ce Pod.

Le lecteur [after_timeout17.py](after_timeout17.py) est limité à cette exécution. Il distingue le premier effacement du retrait des permissions. Le reçu original de l'effacement `3a1261da3faf737ca247c332ba816b7b88537f806ac5fc6763c2284a99423061` a été relu sur les deux comptes. Un second inventaire indépendant en lecture seule `c71338ab205f0a9d34e716484e0d0e7fa451fc6e2bbb3d7d195196b24d511213` reproduit le même état des objets. Le contrôle exige les identités, le démarrage système, l'image, le code et les instants de fin exacts du conteneur expiré. [Complete17.ps1](Complete17.ps1) réemploie le marqueur original et vérifie le retrait des permissions sans exécuter de nouvelle commande dans un conteneur mort.

Les six modèles initiaux ont été restaurés, reçus locaux C16 `47875ab592c6aee9a148741b5b79b14f131ee6beffdc7b379031d802f26a247f` et C17 `8e039a377173396f3653cc67e9eb4bd0af8ad0fa1663faf4595cc9481fe54005`. Ces vérifications administratives ne changent aucun verdict scientifique.
