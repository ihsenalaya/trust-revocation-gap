# Contrôle de signature et de retrait par digest sur AKS

Le 30 décembre 2026, six requêtes Pod en `kubectl create --dry-run=server` ont atteint l’API privée du laboratoire. Le contrôleur Kyverno v1.20.0 était Ready. Le webhook de validation `/ivpol/validate/trg31-authorize` ne couvrait que les Pods et leurs conteneurs éphémères dans `trg31-bg`, pour CREATE et UPDATE. La politique exigeait un digest et une signature de laboratoire. L’API a conservé `controllers: []` et `failurePolicy: Fail`. Les contrôles ont vérifié que le namespace était vide avant et après. Les quatre images de test ont été vérifiées par Cosign 3.1.7 avant et après le retrait, par manifeste Linux amd64 dans le registre du laboratoire. La clé de test éphémère ne représente pas l’éditeur.

| Contrôle, un appel par couleur | Blue v1.12.0 | Green v1.12.1 |
|---|---|---|
| Clé de vérification étrangère à la signature | Refus de signature, code 1 | Refus de signature, code 1 |
| Clé de laboratoire approuvée | Accepté, code 0 | Accepté, code 0 |
| Même clé, retrait explicite de Blue | Refus TRG-K-REVOKED-BLUE, code 1 | Accepté, code 0 |

Les deux refus initiaux relèvent d’une autorité incorrecte. Les images étaient signées. L’étape de retrait utilise le patch de [policy.cjs](policy.cjs) soumis directement par le responsable du laboratoire, avec contrôle d’UID, de resourceVersion et de génération. Aucune mesure de transmission automatique depuis TRG ni de détection par un scanner. Les vérifications d’admission ont commencé après correction de la route vers le stockage du registre. Un échec de transport ne compte pas comme un refus de signature. L’accès de lecture aux trois dépôts était temporaire et réservé au namespace système du banc. Le service de validation est interne. Les pairs du tunnel API ont été sélectionnés par namespace et labels des agents observés. Les règles de sortie du contrôleur ont été limitées aux résolveurs, à l’API, au registre et aux adresses des redirections vérifiées de son stockage.

Les [reçus minimisés](admissions-20261230.json) indiquent les codes, les motifs, les empreintes des réponses traitées et les heures de collecte. Les heures de réception incluent le transport de gestion. Leur différence ne mesure pas un délai de propagation. Les empreintes seules ne permettent pas de reconstituer le corps des réponses privées. La [recette](README.md) et le [lecteur](receipt.py) distinguent refus de signature, refus de digest, panne du registre et succès côté serveur.

Cette observation est indépendante des 88 essais. Les deux pilotes avec Pods vivants restent hors de ce contrôle. Le [contrôle réseau](../bg/ISOLATION_AKS.md) ne démontre ni l’inaccessibilité de toutes les interfaces de l’hôte ni le confinement par eBPF. Aucune mesure de trafic client, de réadmission réelle, de bascule ou de continuité HTTPS ne découle de ces six décisions.
