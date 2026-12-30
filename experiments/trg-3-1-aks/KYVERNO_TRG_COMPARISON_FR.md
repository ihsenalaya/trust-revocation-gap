# Kyverno et TRG · comparaison AKS complémentaire

## Ce qui a été exécuté

Le job Azure isolé `aci-trg31-admission-01` a lu le paquet Helm 3.10.0 par son SHA-256 et vérifié la version 1.20.0 de Kyverno. La [liste de compatibilité](https://kyverno.io/docs/installation/releases/) inclut Kubernetes 1.35 pour cette branche. L'outil CLI rapporte la révision `f666af06e9bd310c7e730f1523c0430e90371a89`. Le rendu des quatre variantes, les cas négatifs du générateur et l'équilibrage sont vérifiés par [test.cjs](kyverno/test.cjs). Le manifeste de contrôle est lu dans [les preuves comparées](evidence/verification.json).

| Fixture locale au job Azure | Règle réellement exécutée | Code | Résultat |
|---|---|---:|---|
| Référence Green avec digest de plateforme prévu | TRG-K-BINDING | 0 | pass 1 |
| Tag mutable à la place du digest | TRG-K-BINDING | 1 | fail 1 |
| Digest Blue présenté avec l'identité Green | TRG-K-BINDING | 1 | fail 1 |

La fixture de la CLI extrait uniquement la règle de liaison, retire son sélecteur de namespace et ne contacte ni registre ni serveur Kubernetes. [Le script](infra/checkadmission.py) montre cette réduction. Les deux rejets sont les résultats attendus de tests négatifs. Ils ne mesurent ni une signature, ni la persistance d'une décision, ni la disponibilité réseau.

## Vérification séparée de la signature

Le [journal expurgé](evidence/signatures.json) conserve les quatre exécutions. À chaque fois, le [banc](kyverno/bench/check.py) a créé trois manifestes OCI synthétiques distincts sur un registre TLS en boucle locale dans la tâche ACR. Cosign 3.1.7 a vérifié la signature avec la clé approuvée, puis refusé la signature étrangère et le manifeste sans signature. Codes respectifs 0, 12 et 10.

| Tâche | Kyverno 1.20.0 sur image approuvée, autre clé, sans signature | Interprétation |
|---|---|---|
| ddk | 1, 1, 1 | Échec d’initialisation. Les deux refus négatifs initialement marqués MATCH sont inconclusifs. |
| ddp | 1, 1, 1 | Les métadonnées TUF demeurent inaccessibles pour le client Kyverno après l'initialisation séparée de Cosign. |
| ddq | 1, 1, 1 | Après accès à la racine publique, absence de signature correspondante pour la clé approuvée. |
| ddt | 0, 1, 1 | Les trois décisions attendues sont obtenues sous le profil local à clé statique sans journal public. |

Le [code de Kyverno](https://github.com/kyverno/kyverno/blob/v1.20.0/pkg/image/verifiers/ivpol/cosign/opts.go#L86-L159) et [Cosign embarqué](https://github.com/sigstore/cosign/blob/v3.1.3/pkg/cosign/verify.go#L845-L868) motivent le dernier contrôle. Le banc génère ses clés éphémères sans publication dans Rekor. Pour cette seule expérience logicielle, le [rendu](kyverno/bench/render.cjs) déclare ce choix dans `cosign.ctlog.insecureIgnoreTlog` et garde le contrôle de clé, de digest, de TLS et la politique Fail. Il retire le sélecteur de namespace et le fournisseur d'identité du registre Azure, absents de la CLI locale. Les clés changent entre tâches. La condition de transparence constitue donc une explication compatible avec le changement de verdict. Le test ne prouve pas une inclusion au journal, une signature amont de Blue, ni le comportement de la politique complète sur AKS. La [politique de déploiement](kyverno/policies.cjs) reste inchangée.

Les [21 régressions du pont de déploiement](gitops/bridge/README.md) ont réussi dans la tâche ddr. Le pont contrôle K3 et K4 avant le passage de Green à une réplique. Il exige l'avis, la réponse d'écriture du bon acteur et les identités associées. La disponibilité des preuves d'audit complètes dans le laboratoire reste à vérifier.

## Plan ky.1

Le [second registre](kyverno/plan.jsonl) ne réaffecte aucune position antérieure. Il contient quatre qualifications, quatre blocs nominaux complets de quatre bras et sept incidents appariés à sept témoins. Les séquences 1243, 2314, 3421, 4132 couvrent chaque position une fois par configuration et chaque succession orientée une fois. C'est l'effectif minimal pour cet équilibrage, sans prétention de puissance. Deux positions maximum par tranche, retour au même état avant chaque bras, aucune mise à niveau pendant le bloc. Même signal signé, horloges, contrôles, CNI, trafic, clients, Green chaude et horizon d'observation que le cas initial. L'absence de refus dans une référence est une observation à conserver à l'échéance.

| Bras | Admission et réévaluation | Intervention additionnelle | Bascules tentées / prévues |
|---|---|---|---:|
| K1 | Cosign, références immuables et contrôle d'autorisation alimenté par l'avis | Admission seule | 0/4 |
| K2 | K1 et lecture de l'état existant | Génération synchronisée de refus Cilium sur le chemin du webhook puis sur les deux sens | 0/4 |
| K3 | K2 avec décision et garde TRG | Aucun filtrage TRG dans le noyau | 0/4 |
| K4 | Même dispositif que K3 | Filtrage cgroup TRG actif | 0/4 |

K1 et K2 reçoivent le retrait du banc via un éditeur distinct, sans utiliser TRG comme moteur de décision. La simple signature ne fournit pas un avis de retrait. K2 teste une remédiation native immédiate plutôt que de dépendre d'un nettoyage planifié. [GeneratingPolicy](https://kyverno.io/docs/policy-types/generating-policy/) peut produire des ressources synchronisées et traiter des déclencheurs déjà existants. Un [DeletingPolicy](https://kyverno.io/docs/policy-types/deleting-policy/) programmé ne prouve pas l'isolement sur un Pod vivant et introduirait une suppression concurrente au drainage. Les rapports d'arrière-plan ne remplacent pas un refus d'admission. Dans K3 et K4, ne jamais créditer l'agent d'un refus déjà établi par la règle de K2. L'effet supplémentaire de TRG peut être nul ou défavorable.

## Chaîne de preuve à qualifier

Les [politiques générées](kyverno/policies.cjs) sont limitées à trg31-bg. [ImageValidatingPolicy](https://kyverno.io/docs/policy-types/image-validating-policy/) exige la signature et une référence par digest sans mutation. Vérifier la clé publique du laboratoire par une seconde voie. Distinguer son autorité de la provenance amont. Vérifier aussi les conteneurs d'initialisation, les identités de service et le rôle de couleur. Aucun accès Azure n'est transmis au workload historique. Le registre privé exige une identité de lecture distincte pour les contrôleurs Kyverno. Les politiques sont préinstallées sur un namespace vide après préparation des ConfigMaps d'identités et avant tout passage à une réplique.

La projection utilise le canal versionné `trg31-decision-{blue,green}` du contrôleur Blue-Green, avec autorisation d'écriture réservée à l'acteur du bras. Les lectures [CEL](https://kyverno.io/docs/policy-types/cel-libraries/) contrôlent l'UID du canal, l'artefact, l'évaluation, le Deployment, la génération minimale, l'état, l'expiration et l'isolement. La politique de canal refuse un remplacement, une génération ancienne et une réouverture de la révocation. L'authentification de l'émetteur repose sur l'API, la génération seule n'authentifie rien. Le validateur TRG existant doit aussi relire la décision signée et son ancre dans K3/K4. Aucun délai nul entre ancre et projection n'est présumé. Une création concurrente échappée est une violation. Conserver les UID de requêtes AdmissionReview et les verdicts de chaque validateur, y compris si plusieurs refusent ou qu'un seul est visible. Un simple 403 n'identifie pas l'auteur.

Avant admission, prouver dans chaque bras le fonctionnement du signataire, le refus d'une signature absente ou étrangère, l'absence de mutation d'un tag en digest, la sélectivité avec labels partagés, les rapports et la prise en charge du CNP. Si le déclencheur du retrait ou la référence du bon UID sont absents, ne lancer aucune mesure. Les contrôleurs et leur accès à l'API doivent rester hors des dépendances circulaires.

Relever les bornes du signal, de l'écriture et lecture du canal, du premier refus d'une nouvelle admission, les admissions intervenues après retrait et le premier intervalle de refus stable. Mesurer aussi la dernière requête utile, le coût CPU/mémoire/API, les erreurs, les sessions interrompues, p95/p99 et les blocages de Green. Perturber Kyverno dans K1–K4, TRG dans K3–K4 et l'agent dans K4, avec témoin distinct avant chaque perturbation. Aucun essai de panne ne remplace un nominal. Les comparaisons K2−K1, K3−K2 et K4−K3 utilisent les quatre blocs entiers, sans réplication par requête.

**Verdict scientifique actuel — NOT_RUN.** Aucun déploiement Kyverno dans AKS. Aucune signature Cosign d'image n'a servi d'autorisation mesurée. Aucune propagation, remédiation réseau ou continuité applicative n'est attribuable à ces bras.
