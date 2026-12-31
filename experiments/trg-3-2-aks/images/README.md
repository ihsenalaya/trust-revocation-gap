# Images 3.2 du pilote AKS

Deux contextes distincts suffisent. Le contrôle réunit le véritable opérateur et le binaire d’admission, qui contient les modes webhook, signature, émission et gate. Le second contexte produit l’agent et le programme eBPF 3.2. Les modes de l’admission se lancent séparément avec leurs propres droits et volumes. Aucune clé et aucun jeton ne sont compilés.

## Projection de sources et vérification

Depuis ce dossier, définir `$operator` comme racine du module Go d’origine, contrôlé sur les 28 fichiers de `controller/base.sha256`. Définir `$aks` comme le dossier `experiments/trg-3-1-aks` de la version voisine. Sa seule contribution est le script d’extraction LLVM. Les sources 3.1 eBPF sont lues dans `experiments/trg-3-1-ebpf-enforcement/lecture` dans le même arbre que les sources 3.2. Utiliser un chemin neuf `$ctx` hors dépôt dont le parent existe.

```powershell
python -I -B test_images.py --operator $operator --aks-root $aks
if ($LASTEXITCODE -ne 0) { throw "test de projection" }
python -I -B context.py --operator $operator --aks-root $aks --dest $ctx
if ($LASTEXITCODE -ne 0) { throw "projection" }
```

Sans `--dest`, la seconde commande imprime les empreintes sans écrire les fichiers. L’empreinte de contexte est le SHA-256 des lignes UTF-8 triées par chemin relatif, sous la forme `hex  chemin` avec LF. Le calcul inclut le Dockerfile et le manifeste interne de toutes les autres entrées. Seuls les fichiers sélectionnés par le script sont à transmettre au constructeur.

| Contexte | Empreinte de référence |
|---|---|
| control | `db6fd00ccf92aeb8143a34f3e1b569047a7ff6decc2612cfcb87a2dc4e8e9d3f` |
| agent | `1d465e8f92b2f4c3cfa5821c9debeb6385ff93c4e36ee97b4dee9875e85b610e` |
| pilot/overlay.py, commun | `9b271bf71629fdcafc1551d7cababa20869a49525bc7da99e58c005447260de5` |

La vérification complète nécessite Linux amd64, Python 3, Go 1.27.5, gofmt, cc et Clang avec la cible bpfel. Définir `CLANG` sur le chemin absolu de clang. Les modules Go vérifiables par les go.sum doivent être en cache. Le test utilise des répertoires temporaires neufs, coupe les téléchargements Go et n’attache aucun programme au noyau.

```bash
python3 -I -B test_images.py --operator "$operator" --aks-root "$aks" --compile
```

Le constructeur n’inclut pas GNU patch. La projection applique exactement les trois ajouts du diff `integration.patch` à deux fichiers dans une copie, vérifie le diff, les entrées et les sorties contre les SHA obtenus avec GNU patch sans tolérance, puis le constructeur vérifie à nouveau les deux fichiers après copie dans le module provisoire. Le test Linux interdit tout appel à patch, y compris pour l’agent.

Le build exécute les régressions 3.1, le portage 3.2 puis le contrôle de placement restreint aux deux hôtes épinglés par le pilote. Pour l’agent, le manifeste dérivé 3.2 est contrôlé avant de restreindre le montage au cgroup du Pod. Les tests Go et le test C natif couvrent cet assemblage. Le SHA-256 de l’objet eBPF est compilé dans l’agent et le test local vérifie ce lien ainsi que les types ELF et les modes des exécutables.

## Construction sur ACR

Commandes à exécuter exclusivement par le responsable du registre sur les contextes validés, avec des étiquettes neuves. En cas d’échec, conserver les journaux et interrompre la suite. Ces commandes construisent et publient les images.

```powershell
az acr build --registry $ACR --platform linux/amd64 --image trg/d32-control:r1 --file Dockerfile "$ctx/control"
if ($LASTEXITCODE -ne 0) { throw "construction contrôle" }
az acr build --registry $ACR --platform linux/amd64 --image trg/d32-agent:r1 --file Dockerfile "$ctx/agent"
if ($LASTEXITCODE -ne 0) { throw "construction agent" }
```

Le constructeur Go est référencé par digest. ACR dispose du proxy de modules Go avec les contrôles Go et du dépôt Debian Bookworm signé pour l’extraction LLVM. Conserver les lignes SHA des paquets, des fichiers produits et le digest OCI de chaque image. Utiliser le digest OCI pour le rendu. Une étiquette n’identifie pas un contenu immuable.

| Image scratch | Fichiers embarqués | Réglage |
|---|---|---|
| control | `/operator32`, `/admission32` | UID et GID 10001, fichiers 0555. L’init gate utilise l’entrée par défaut `/admission32 gate` sans surcharge. Pour le serveur et les opérations de signature, changer les arguments. Pour le contrôleur, imposer la commande `/operator32` avec ses arguments propres. |
| agent | `/trg-agent`, `/trg31.o` | UID et GID 0, modes 0500 et 0400. Entrée `/trg-agent run`. Toute capacité ou vue hôte doit être admise séparément dans le rendu du pilote. |

## Résultats de compilation locale

Sous Linux amd64 avec Go 1.27.5 et Ubuntu Clang 15.0.7, les cinq tests hors cluster ont réussi. Les SHA des fichiers sont distincts des digests OCI.

| Fichier | SHA-256 local |
|---|---|
| operator32 | `fc7bdd8e63e88e4caecf46ae2955deeb45a7643f4d9dc0018780a9a2e3fbaf99` |
| admission32 | `8192802cf28fee67f04ccc03cc82e38c7f423ed1b3337cc0088b090ad85c676b` |
| trg-agent | `c554706dd36c3ffc740d1330078b662331bfb29bbb8384c4ded6162418aff000` |
| trg31.o | `abfe0b7aee64615a2690bf2594a6d01154a73f0bfece7e07e722d4e0f72cd95c` |

ACR utilise Debian Clang 15.0.6. Pour l’agent et le programme eBPF, retenir le couple effectivement lié par cette construction. Les dépendances auxiliaires du dépôt Debian peuvent évoluer. La vérification locale ne prouve ni le chargement du programme, ni l’efficacité de la politique sur AKS, ni la reproductibilité octet par octet du manifeste OCI.
