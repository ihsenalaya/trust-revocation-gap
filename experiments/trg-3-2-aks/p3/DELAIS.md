# Contrôle du délai d’application à 60 secondes

En complément du [critère de convergence](README.md), vérifier le délai du dernier relevé des canaux. Le programme [limit.py](limit.py) appelle le rejeu privé complet pour les deux copies et retrouve les 80 origines signées. L'origine de chaque cible est le champ issued_at du retrait, tronqué à la microseconde comme dans le lecteur initial. Les temps utilisent le même domaine UTC que celui de la campagne P3. La fin du relevé de tous les canaux donne une borne haute commune. Par prudence, ajouter la marge entière de 5 ms de l'horloge pour cette vérification supplémentaire. Un canal appliqué observé trop tard n'est pas daté rétroactivement. Une observation tardive ne prouve pas une application tardive.

Le critère conjoint exige 80 confirmations API, une observation stable, les 80 canaux révoqués et appliqués, et les deux fins dans les 60 s de la première émission, marge comprise. Publier aussi les effectifs par origine individuelle. Ne pas confondre la confirmation API avec l'arrêt Linux. Mesurer les différences de durée de convergence, CPU de l'opérateur, mémoire maximale et attentes en file par rapport à chaque rang de la série 3.1. Ces quatre rangs sont sélectionnés sur incident, avec un exemplaire de chaque version. Aucun effet causal individuel ne peut être isolé à partir de ces différences.

Usage privé depuis ce répertoire avec les dictionnaires d'octets des deux comptes, le nom de l'unité et le numéro de tentative.

```python
import audit32, limit
r = limit.timing(audit32.reader(aks_root), left, right, unit, attempt)
```
