# Adaptive88H — borne entière de la période Medium

Essai exploratoire distinct, défini avant acquisition. [Diagnostic et calcul exact](../DIAGNOSTIC.md) · [Paramètres du parent G](../README.md)

Sur h07, la borne basse du délai moyen restreint de G en Medium dépasse la borne haute de HG. L’essai utilise ce bloc une seule fois. L’empreinte des [témoins déjà validés](../../../results/hg07/h07.csv) et le sens de l’écart sont vérifiés avant le rendu. Aucune répétition fondée sur le résultat. Les 88 essais initiaux gardent leur dénominateur.

Le seul paramètre fonctionnel modifié est la période Medium de 6 050 à 6 025 ms. Il s’agit du plus petit entier admissible en conservant le débit nominal maximal de E, les périodes High et Low de G et les trois espacements minimaux. Le [calcul](overlay.py) n’a aucun accès aux dates des retraits. Le minimum Medium demeure 6 010 ms après réponse. High reste à 5 000 / 4 810 ms et Low à 8 610 / 8 600 ms. Les limites de 120 GET sur 60 s et 144 GET sur 72 s s’appliquent à toutes les fenêtres glissantes semi-ouvertes de la trace. Le garde-fou de débit moyen reste celui des tests de G. Le processus et le transport restent ceux de G avec un seul exécutant.

Chaque bras de 72 s a quatre retraits par priorité. Le critère principal est le délai moyen restreint à 30 s de la publication à la confirmation API observée en Medium, H moins G. Si la borne supérieure de la différence est strictement négative, la détection est plus rapide sur cette trace. Si sa borne inférieure est strictement positive, elle est plus lente. Sinon, le sens reste indéterminé. Les mêmes critères s’appliquent aux contrôles High et Low et aux comparaisons secondaires avec HG, E et F. Conserver les censures, les détections à 5 et 10 s et les intervalles dépassant τ = 9 s. Publier les GET source, les requêtes Kubernetes, le CPU du processus et sa mémoire pour les bras disposant de ces données. Deux sessions séparées ne permettent aucune inférence causale générale.

Les contrôles de G sont conservés dans le contexte de compilation et rejoués dans la projection H avec la seule valeur attendue de période Medium adaptée. Le SHA-256 du binaire H est indiqué dans [binary.sha256](binary.sha256). Les commandes suivantes préparent des répertoires neufs avec les mêmes outils que G. L’image doit être construite et identifiée par son digest avant de rendre les objets.

```sh
python3 -I -B build.py "$AKS31"
python3 -I -B context.py --aks-root "$AKS31" --dest "$CONTEXTE_H"
python3 -I -B prepare.py --aks-root "$AKS31" --dest "$DOSSIER_PRIVE/a32h1" --digest "$DIGEST_H"
```

Le rendu privé fournit `New-A32HManifest` et `Test-A32HReplicaPair`. Le préfixe du premier essai est `a32h-h07-01`. Le lecteur exige les deux copies et les mêmes contrôles de provenance que G.
