# Retrait vérifié des groupes de préparation

Le périmètre est celui des dix groupes du [relevé avant retrait](../evidence/power.json). L’accord porte sur les groupes ACI temporaires dont les traitements sont terminés et les journaux, les états et les empreintes sont vérifiés sur deux comptes. Il ne concerne ni les deux comptes, ni les disques, ni le registre, ni un cluster, ni d'autres ressources.

## Chaîne de conservation

[Azure Automation](https://learn.microsoft.com/en-us/azure/automation/enable-managed-identity-for-automation) a exécuté un runbook à la demande en France Central avec identité propre. Le runbook de copie lit le groupe et le journal disponible du seul conteneur runner. Il refuse toute ressource hors de la liste de référence, un volume monté, une identité divergente, une charge active, un journal vide, un journal à la limite de troncature ou des sorties à risque. Le test ne permet pas de retrouver une sortie qui aurait déjà disparu de l'API avant la première lecture.

Pour chaque groupe, [le producteur](seal.py) relit les observations en amont et écrit dans chaque conteneur privé de preuves trois objets en création conditionnelle. Les octets de la commande et les valeurs d’environnement ne sont pas publiés. Leurs empreintes et les états d’exécution font partie de la copie privée. Chaque objet est relu et vérifié par SHA-256 et par égalité des octets. L'identité de copie ne peut pas retirer de groupe.

Une seconde vérification reprend les deux copies et les compare à l'état de contrôle et au journal encore disponible. La première passe a arrêté le contrôle sur une comparaison de type entre une chaîne et un DateTime. Les deux valeurs indiquaient le même instant UTC. Les deux instants sont désormais comparés dans la représentation UTC du relevé de référence. Les comparaisons de début et fin avec l'archive restent à la résolution de l'API. Les dix contrôles à blanc sont passés avant la passe autorisée. Un dernier contrôle de l'état terminal précède chaque retrait. Le retrait utilise l'identité de gestion de la campagne et ne modifie aucun disque ni service de stockage.

Les dix requêtes individuelles après retrait ont répondu HTTP 404. L’inventaire du groupe n’a retrouvé aucun de ces noms. L’API régionale a rapporté zéro cœur standard utilisé sur dix à 23 h 51 min 51 s UTC. Les workflows de contrôle désactivés sont conservés. [Les quotas ACI](https://learn.microsoft.com/en-us/azure/container-instances/container-instances-resource-and-quota-limits) sont distincts des quotas des familles de VM AKS.

## Relecture sans action destructive

- [Manifeste public et empreintes des dix journaux](../evidence/archive-summary.json)
- [Contrôles après retrait](../evidence/retired.json) et [relevé ARM](../evidence/after-retirement.json)
- [Rejeu ACR](../evidence/retirement-replay.json) de la révision `f7adfdfa6a7386d02296e238e2abcc189bcd2972`

Le test [replay.py](replay.py) reconstitue les dix empreintes des manifestes. Il ne peut pas certifier seul des journaux non publics. La vérification privée a été réalisée avant le retrait. Le [rapprochement comptable](../metering/reconcile.py) vérifie séparément les activités enregistrées et évite d'effacer la dépense d'un groupe archivé. Un état Azure courant vide ne remet pas la dépense à zéro.

Depuis la racine du dossier AKS, les lectures de contrôle suivantes ne lancent ni calcul ni retrait.

```powershell
./retire/confirm.ps1
./infra/check-results.ps1 -Run dde
```

Le script de retrait n'est jamais appelé par le rejeu. Son paramètre d'exécution reste désactivé par défaut. Ne pas réemployer les noms archivés pour un nouveau travail.
