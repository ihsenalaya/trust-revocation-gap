# Trust Revocation Gap sur kind · décembre 2026

[Rapport et résultats](RAPPORT_TRG_AZURE_FR.md) · [Validation](VALIDATION.md) · [État des campagnes](STATUS.md) · [Protocole](protocol.yaml) · [Figures](figures/)

184 unités achevées sur 380 prévues sous kind, dont 45 essais partagés P1/P4, 5 suivis longs, 78 vagues P3 et 56 bras P5. P2 reste bloquée faute de Cilium. Les deux workers partagent un hôte WSL2. Azure a servi au stockage des images. L’arrêt est lié à l’espace disque.

## Rejeu hors ligne

Depuis ce dossier, sous Linux avec Python 3.12.16 et cryptography 48.0.1, utiliser un environnement Python isolé. Le rejeu ne demande ni Kubernetes, ni Docker, ni accès Azure.

    sha256sum --quiet -c SHA256SUMS
    mkdir -p tmp
    python3 -B -m unittest discover -s tests -v
    python3 -B tools/replay.py derivedLocal
    python3 -B tools/replay.py --check derivedLocal

Le code original est celui de la racine du dépôt au commit 796b068f7323cc06455b6a17346aa0790b81ef3a. La source signée nécessaire au rejeu est également disponible dans work/scripts/phase10. Les outils de collecte sont ceux de la campagne isolée. Leur réutilisation exige une nouvelle cible, une copie de travail et une nouvelle qualification.

## Périmètre de la copie Git

Les données de raw/ et pilots/ conservent les tentatives invalides et les journaux signés. Les noms du poste, identifiants système et références Azure sont pseudonymisés. Les sommes des journaux transformés et du dossier sont recalculées. Les preuves signées, les valeurs mesurées et les identifiants expérimentaux sont conservés. Les archives éditoriales et leurs inventaires, accès, caches, binaires, dépendances et images OCI restent hors du dépôt.

Le vérificateur de rejeu contrôle les empreintes des sources et les références des deux exécutables absents via inventory/executables. Le contrôle de collecte original reste intact dans src/lab.py. Les scripts Azure requièrent des paramètres explicites. Aucun déploiement ne fait partie du rejeu.
