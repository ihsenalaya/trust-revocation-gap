# C18 sur le nœud B — relecture après fermeture

## Origine et hypothèse

Pendant la fenêtre de renouvellement de C15, un seul des 127 reçus signés a signalé `decision_unavailable`. Le reçu 243 autorisait g62. Le 244 a refusé la lecture `channel_mixed` après quatre GET réussis. L'écriture du journal signé g63 s'était achevée au moins 108,467 ms avant le premier de ces GET sur la même base monotone. Le 245, rattaché au 244, a validé g63 après les sept lectures ordinaires. L'intervalle de fermeture est compris entre 526,654 et 526,674 ms. Les compteurs de refus ont crû de cinq dans chaque sens entre ces deux reçus. Ils ne permettent pas d'identifier à eux seuls des opérations applicatives.

Le contrôleur écrit le journal, l'ancre et la publication de la décision sur des objets distincts. Ces écritures ne constituent pas une transaction Kubernetes. La publication g62 lue pendant le renouvellement de l'ancre vers g63 est l'explication compatible avec leur ordre. Le reçu C15 ne contient pas les deux valeurs brutes. Il établit leur discordance, sans permettre de prouver directement son orientation. L'hypothèse de C18 est qu'une nouvelle lecture complète démarrée plus tôt après la fermeture peut raccourcir la coupure dans ce cas particulier. Une relecture trop précoce peut aussi rencontrer une publication encore incomplète.

## Variante prospective

Les trois images reprennent les [contextes Fresh16](../identity/) avec les références de noms limitées au nouveau périmètre C18. Les anciennes autorités n'y sont pas admises. La sonde applicative reste fresh16. La logique du contrôleur et le programme eBPF demeurent inchangés.

Le seul cas susceptible de bénéficier du nouveau calendrier est une observation `channel_mixed` sur un bail actif et non expiré. L'agent exige exactement le successeur signé TRUSTED dans le journal et la même chaîne d'octets dans l'ancre, une décision `applied` conforme au bail précédent et les identités déjà liées. Le champ signé `read32.early_mixed` conserve les deux générations et les empreintes des cartes de données et des enregistrements. Ce marqueur indique une observation éligible. Seul un second reçu associé par `retry_of` documente la reprise réelle.

L'agent ferme d'abord le grant, contrôle le résultat et publie le reçu signé de refus. Toute erreur à cette étape interdit le cycle rapide. Il n'y a qu'une relecture supplémentaire, avec les sept GET et les contrôles d'identité, de journal, de génération et de fraîcheur habituels. Le successeur doit de plus être identique aux octets signés observés au refus. Le budget initial exigé reste 375 ms. Dans cette seule branche, les 125 ms d'attente sont soustraites de l'échéance disponible pour les entrées-sorties. Le minimum utile de 250 ms, la garde du prochain cycle de 25 ms, la marge de 5 ms, la date d'expiration antérieure et l'anti-rejeu sont préservés. Les autres reprises conservent leur attente d'origine. Une preuve absente ou incohérente ne peut ouvrir le filtre.

## Contrôle hors cluster

Depuis ce dossier, utiliser un répertoire neuf et les sources privées de la [chaîne de construction](../identity/README.md).

```powershell
python -I -B build.py --root $work --out .local/ctx01
python -I -B offline.py .local/ctx01/agent .local/test01
```

Le contrôle local vérifie le contexte épinglé, reconstitue le module, produit le binaire de tests Linux amd64 hors ligne et exécute la suite de l'agent à trois reprises. Sous Windows, seule l'exécution du binaire de tests passe par WSL. Les nouveaux tests couvrent le cas signé positif, treize altérations ou inéligibilités, l'absence de fermeture certifiée, le refus sur lecture unique, la substitution, la date limite et le budget de relecture sous horloge contrôlée. Le diagnostic de montage `fixture` est une régression négative du parent. Aucune charge de test ne nécessite de charger un programme noyau.

| Contexte | Empreinte SHA-256 de la liste de fichiers |
|---|---|
| control | `da638eb28ddba1f01e8f2c5bb3d3f7fe1b2897305bd6fa3f4e909cc1659ae312` |
| agent | `3551a967ea94007c58c44a746436ead36599b7427f4a4d3f3f7803718c3e0086` |
| observer | `2fd00fba02d66a4cfbd4439db2f4bf7a2d4009f43ad56d75e8151bc1883f491b` |

Ces empreintes sont calculées avant construction des images. Le résultat logiciel local avec Go 1.25 ne remplace ni la construction ACR prévue avec Go 1.27.5 ni une observation AKS. Une acquisition sans marqueur exploitable ne démontre aucun effet de cette reprise. C15 et C18 diffèrent également par la sonde applicative. La comparaison d'une seule exécution ne permet pas une attribution causale.
