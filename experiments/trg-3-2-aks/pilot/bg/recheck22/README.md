# Blue-Green sur AKS, contrôle réseau du 31 décembre 2026

À 22 h 01 UTC, les [deux nœuds](workers.json) étaient prêts. Aucun ne satisfaisait le sélecteur de placement jetable. Le pool système héberge d'autres charges expérimentales. L'API est privée, avec Azure CNI Cilium. Les deux pilotes historiques restent **NOT_RUN**. Aucune image ingress-nginx ni requête d'exploitation dans cette acquisition.

| Observation TCP sur cinq Pods bénins | Observé | Attendu |
|---|---:|---:|
| Échos autorisés, y compris le témoin | 15 | 15 |
| Expirations vers le port 8081 pour les deux couleurs | 6 | 6 |
| Expirations vers l'autre namespace pour les deux couleurs | 6 | 6 |
| Expirations à l'ouverture vers le service de métadonnées | 6 | 6 |

Les échos ont une réponse réconciliée côté serveur par destination et par port. Les expirations atteignent au moins 700 ms. Aucun contenu HTTP ou appel d'identité vers les métadonnées. Ces 33 observations proviennent de trois cycles corrélés. Les expirations ne prouvent ni leur cause, ni l'absence de tout accès cloud. Les [sondes TCP](samples.csv) ne mesurent ni la révocation d'un contrôleur, ni une bascule, ni une interruption HTTPS.

## Preuves

- Acquisition distincte `bg32-261231-2201`. Les étiquettes de périmètre et le nom interne du profil de chauffe sont ceux du banc existant. Les identités de Pods et le stockage sont propres à cette exécution.
- [Journaux des cinq sondes](streams.json), [contrôle privé projeté](control.json) et [empreintes](SHA256SUMS). La relecture privée a vérifié huit NetworkPolicies, deux règles Cilium temporaires, les comptes, la plateforme, les conteneurs et leurs empreintes. L'image bénigne est épinglée à `sha256:156f6df2f9ad00bd1de901b26b542dbb51a731cc7dc96b78da4d288733c8e824`.
- SHA-256 de l'instantané privé relu sur deux comptes Azure avant le retrait des cinq Pods, dont l'absence a été vérifiée ensuite : `1ab30f7d85d83a1096856f9d62d8fa969121cb7629f74b917616bb4c8c17ce84`. La comparaison publique ne reconstitue pas les UID, adresses et identités privées.
- La commande distante ne disposait pas de gzip. L'archive tar a été transmise en base64, puis compressée avant le même décodage et la même vérification. La création groupée des deux règles produisait deux objets JSON séparés. Les deux règles ont été relues avant les sondes.

## Rejeu public

Depuis ce dossier, définir BG31 sur le dossier [direct88/bg à la révision 07da02f](https://github.com/ihsenalaya/trust-revocation-gap/tree/07da02f0c5da616bfb29057d365ca64c247cfd27/experiments/trg-3-1-aks/direct88/bg). Le lecteur recalcule les séquences, horodatages locaux, réponses, délais, agrégats, empreintes des journaux et CSV avec le lecteur d'origine. Le dernier contrôle relit l'inventaire des nœuds avec le contexte historique. Son code 2 signale une qualification d'isolation incomplète.

```sh
export BG31
sha256sum --quiet -c SHA256SUMS
python3 -I -B verify.py
python3 -I -B ../decision.py --workers workers.json --aks-root "$BG31/../.."
```
