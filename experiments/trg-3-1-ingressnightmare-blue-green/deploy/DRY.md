# Contrôle des manifestes sans installation

Le deuxième passage de `dry.sh` valide **48 demandes de création simulée par bras**, 46 objets du rendu et deux destinations supplémentaires du webhook Ingress pour la suspension et Green. Les 96 demandes ont été acceptées séparément avec `dryRun=All` et `fieldValidation=Strict` sur une API Kubernetes 1.29.0 éphémère. Le contrôle négatif commun, un champ inconnu sur ConfigMap, a été rejeté. Le test Go a pris 8,11 s. `dry.txt` contient une ligne par objet et `dry.sha256` les empreintes des entrées au départ et vérifiées en fin de test.

| Passage | Résultat et décision d’inclusion | SHA-256 du journal privé |
|---|---|---|
| 1 | Les requêtes ont été acceptées. L’empreinte de render.py a changé pendant le passage. Exclu. | `b122acf917ccda81c9286ce9bdb4a24f4a0358edaa91bac0de830788b4823894` |
| 2 | Rendu figé, empreintes stables, inclus. La capture garde séparément la trace Go et le hash du rendu. | `dd8ce8cc03e707e3451ea0f136f50c5061ada7fc95f1ef0fa67f92e95a78d402` |

L’API et etcd sont locaux sur loopback, sans kubeconfig ni contrôleur du banc. Le test force `UseExistingCluster=false`. Seules la CRD d’origine et deux namespaces de test sont installés sur l’API vierge pour permettre la validation. Le client interdit les écritures hors simulation sauf la préparation de namespaces. Les deux inventaires, avant puis après, ne trouvent aucun Pod, nœud, Deployment, DaemonSet ou ValidatingWebhookConfiguration. Aucune image n’est tirée et aucun webhook n’est invoqué. Les réponses d’API ne prouvent ni conformité opérationnelle aux droits du banc, ni disponibilité des services, ni fonctionnement des points d’entrée ou des filtres.

`dry_fixture.py` reprend les trois digests du reçu `checks/acr.json` avec des URLs fictives sous `lab.invalid` et les deux index épinglés dans le contrôleur. Les trois AC du contrôle sont synthétiques, distinctes et créées en mémoire. La clé publique configurée est une suite d’octets factice. La trace exclut les certificats, les adresses, les chemins locaux et les identifiants d’instance. Le hash de rendu normalisé remplace uniquement les caBundle éphémères. Aucun objet Secret n’est soumis dans ce test.

## Reproduction

Sous Linux amd64 dans ce dossier, définir `OP` vers l’original `operator` de la révision 796b068, `GOCACHE` et `TMPDIR` vers des emplacements privés adaptés, `KUBEBUILDER_ASSETS` vers les trois exécutables épinglés dans le script. Préparer Go 1.27.5, les modules locaux et le Python système avec `cryptography`. Le script désactive le téléchargement de modules. Employer une sortie neuve.

```bash
sha256sum -c dry.sha256
bash dry.sh "$OP" "$TMPDIR/dry-replay"
diff <(grep -v '^--- PASS:' dry.txt) <(grep -v '^--- PASS:' "$TMPDIR/dry-replay/dry.txt")
/usr/bin/python3 -I -B test_pki.py
```

## Certificats distincts du test d’API

`test_pki.py` génère deux jeux temporaires, vérifie les permissions privées, le refus de réutilisation, la filiation de la clé Ed25519 et les quatre AC distinctes. Les six négociations TLS 1.3 via MemoryBIO ont réussi. Les six mauvais noms et les six mauvaises AC ont été refusés. Aucun socket n’est utilisé. Les deux tests Python ont réussi.

Pour une préparation privée explicitement autorisée, la commande `/usr/bin/python3 -I -B pki.py NOUVEAU_REPERTOIRE_PRIVE` écrit un dossier 0700 sous un parent de confiance hors publication, de préférence en mémoire temporaire. `config.json` fournit les quatre paramètres publics à fusionner avec les références d’images et la configuration du bras. Les AC privées ne sont pas enregistrées. Les certificats sont valables jusqu’à 24 h après émission. `secrets.json` contient six Secret distincts à protéger, dont les certificats de validation et les deux clés des Ingress de test. `ingress-ca.crt` fournit la racine pour le générateur. `seed.ed25519` reste exclusivement chez l’autorité émettrice hors cluster. Ne jamais archiver ces sorties, les envoyer à un service de construction ou les réutiliser entre essais. Prévoir un environnement jetable sans secrets réels et détruire le matériel généré après usage.

