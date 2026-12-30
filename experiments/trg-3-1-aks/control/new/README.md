# Assemblage initial des pièces ARM et Blob

L’assembleur rapproche les lectures déjà réalisées par le superviseur dans Azure. Il ne fait aucun appel, aucune écriture et aucune évaluation d’autorisation. Le code de lecture du groupe doit rester celui de `facts.lab_only`, avec son jeton IMDS limité au groupe. Les lectures régionales proviennent de `facts.public_capacity` dans une session séparée déjà approuvée.

## Intégration dans le superviseur

Rendre le dossier `control` approuvé importable. Les cinq arguments sont des dictionnaires en mémoire. Utiliser un dictionnaire vide pour une source indisponible.

```python
from new.assemble import from_arm
import admit

files, report = from_arm(lab, regional, identity, sources, other)
# Le superviseur conserve ces octets uniquement dans Azure privé.
material = {
    key: value if type(value) is bytes else admit.pack(value)
    for key, value in files.items()
}
```

Le rapport est toujours `decision="NOT_EVALUATED"` et `authorizes_aks=false`. Seuls les noms de pièces et les motifs structurels y figurent. Les valeurs de `pieces` distinguent les données observées, partielles, manquantes ou incohérentes. Une observation peut être défavorable. Une pièce inexploitable n’efface aucune autre observation indépendante. Ne pas traiter une simple lecture réussie comme une approbation.

| Argument | Contrat |
|---|---|
| `lab` | Premier élément du retour de `facts.lab_only`. Les fichiers JSON sont déjà décodés. Les statuts et le journal ARM sont conservés séparément. |
| `regional` | Premier élément de `facts.public_capacity`, idéalement obtenu avec le même `lab-resources.json`. Le rapprochement accepte aussi le statut `nodes-group.json` séparé. En cas de divergence avec `ownership.json`, aucune preuve de propriété n’est fournie. |
| `identity` | Objet `identity.json` approuvé, conforme au mode initial de `admit.Gate.actor`. L’acteur, le rôle et la phase ne sont pas déduits d’un jeton. Le GUID de rôle peut être complété uniquement à partir de la définition lue et recoupée. Les propriétés étrangères au contrat sont écartées. |
| `sources` | Octets des quatre sources gelées sous les clés `terraform/cluster/admission.tf`, `terraform/cluster/cluster.tf`, `terraform/cluster/identity.tf` et `terraform/cluster/versions.tf`. Facultativement, les octets du plan à la clé `plan.jsonl`. |
| `other` | Lectures et attestations supplémentaires décrites ci-dessous. Aucune valeur favorable implicite. |

## Rapprochements complémentaires

- `other["blobs"]` est une liste de deux GET complets du plan. Chaque objet fournit `url`, `status` entier 200, `headers` dictionnaire des en-têtes de réponse et `body` en octets. Employer un GET direct par compte, sans redirection ni SAS. Le chemin doit appartenir à `/evidence/`. Au transport, rejeter les en-têtes répétés avant création du dictionnaire. Le code contrôle les comptes, l’empreinte du contenu, les deux identifiants de requête distincts, l’absence de réponse partielle et `x-ms-server-encrypted`. Une valeur `false` reste défavorable. Les seuls objets `bytes` renvoyés sont `a-plan.jsonl` et `b-plan.jsonl`. Les résumés `a-blob.json` et `b-blob.json` ne contiennent ni chemin de blob ni en-têtes bruts. La propriété de chiffrement se limite aux objets relus.
- `other["tfstate"]` est une attestation indépendante de la forme `{account, container, authentication, effective_writers, evidence_sha256}`. Le compte est le primaire, le conteneur est `tfstate`, l’authentification est `Entra`. Le superviseur doit vérifier l’empreinte du justificatif et l’exhaustivité des écrivains effectifs, héritages compris. La définition du rôle append et le refus de clés partagées ne suffisent pas à établir ces écrivains.
- `other["network"]` contient `campaign`, `reserved` égal à la réservation approuvée, `comparison_sha256` calculé sur les octets exacts de `admit.pack(regional["network-overlap.json"])` et les cinq listes explicites `peerings`, `foreign_routes`, `gateways`, `foreign_links`, `exposed_services`. Toute liaison étrangère ou absence de constat suspend la production de `network.json`. Le constat agrégé reste disponible. L’autorité doit établir la visibilité complète des réseaux avant d’approuver la réservation. Cette forme agrégée n’est prévue que pour la création.
- `other["role_read"]` est facultatif lorsque `lab["append-role.json"]` existe. Il permet de recouper une lecture séparée de la définition au niveau du groupe avec `path` ARM relatif complet, suffixe `?api-version=2022-04-01`, `status` entier et `body` JSON en octets. Le retour doit présenter l’ID canonique d’abonnement, le GUID déterministe attendu, l’unique groupe comme portée assignable et les deux seules opérations Blob de lecture et d’écriture. Le chemin de la requête et l’ID retourné ont donc des portées différentes. Ce contrôle ne prouve aucune affectation effective.
- `other["cluster"]` est l’objet ARM complet d’un GET approuvé de la cible. Sa projection exige une présence 200 de la même cible avec état concordant. Un simple `target-presence.json` ne fournit ni profils de nœuds ni preuve d’un cluster privé. La projection exclut identifiants de connexion, FQDN, certificats et champs supplémentaires. Pour l’étape de création, la présence de la cible doit rester bloquante.

## Limites de preuve

`target.json` décrit la cible déclarée et les quatre empreintes de modules. Il exige un plan vérifié provenant des sources ou de l’un des GET. L’extraction vérifie les affectations simples des fichiers gelés et les paramètres de la campagne. Son rôle est limité à cette forme de sources. Le superviseur doit encore contrôler les empreintes des fichiers approuvés indépendamment, puis le plan Terraform réel.

Les propriétés silencieuses du fournisseur restent silencieuses. Cela inclut `isPreview` pour la version, `anonymousPullEnabled` pour le registre et `publicAccess` pour un conteneur. L’état d’un conteneur ne prouve pas le chiffrement d’un blob. Un quota réseau partiel ne confirme pas le SKU. Un 404 isolé ne prouve pas l’absence d’opération antérieure. Le rapport signale les lacunes connues sans combler les champs. Les données brutes et les journaux de transport doivent être conservés séparément.

L’assembleur ne certifie ni l’origine des objets passés en mémoire, ni leur fraîcheur, ni l’identité et les droits des acteurs. L’autorité extérieure doit vérifier les journaux, les deux copies et les pièces complémentaires avant de constituer un index indépendant. Les décisions financières, l’arrêt, la garde externe, le travail disponible, les horloges, la qualification AKS et l’admission scientifique restent séparés.

## Tests logiciels à lancer dans Azure

Stager les fichiers de `control/new`, `control/admit.py`, `control/clock.py` et les quatre sources de `terraform/cluster`, puis appeler depuis la racine des sources.

```sh
python3 -I -B -S control/new/test_assemble.py
```

Les doubles sont créés uniquement en mémoire et ne sortent pas du processus de test. L’empreinte de plan du témoin n’est substituée que pendant chaque test. Les tests ne déclenchent aucune requête et ne produisent aucune pièce réutilisable en admission.
