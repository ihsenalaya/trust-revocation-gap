# Rejouer C1 sur une copie neuve

Depuis le répertoire contenant le ZIP et son empreinte, sous Linux ou WSL avec Bash, Python 3.12.16, GNU coreutils et patch. Utiliser un répertoire temporaire disposant d’espace. Aucun accès Kubernetes ou réseau n’est nécessaire au rejeu public.

~~~bash
(
 set -euo pipefail
 umask 077
 sha256sum --quiet -c controle-trg-contre-audit.zip.sha256
 dest=$(mktemp -d)
 python3 -I -B -m zipfile -e controle-trg-contre-audit.zip "$dest"
 cd "$dest"
 sha256sum --quiet -c SHA256SUMS
 python3 -I -B verify.py
 sha256sum --quiet -c SHA256SUMS
)
~~~

Pour la vue Git, exécuter les trois dernières commandes depuis lecture. Le vérificateur doit retourner 0 pour la concordance de l’audit. Il attend expressément le code de couverture 2 de l’archive 3.0. Une discordance de code interrompt le contrôle. Ce résultat ne vaut aucune admission.

Le fichier reference/controle-trg-kind-30.zip contient le registre evidence/Attempts.csv avec ses identifiants et les liens retry_of, les 420 lignes de Coverage.csv, Supplementary.csv, les tables et les protocoles de la branche f803ac9. Extraire cette archive pour les consulter. Elle contient également les archives publiques 2.2 et 2.5. L’exécution de verify.py dans le parent est volontairement distincte du contrôle de l’audit.

Les scripts Python lisent les projections filtrées et recalculent les tableaux dans des répertoires neufs. [summary.py](summary.py) recalcule les enveloppes descriptives P2, les familles Holm et les figures. [Le script Go séparé](controller/replay.sh) exige le code du prototype à 796b068 et les dépendances en cache. Sa procédure est dans [la note contrôleur](controller/README.md). Les tests de Go et de serveur en boucle locale ne sont pas inclus dans le compte des tests Python.

### Réextraction privée en lecture seule

Les fichiers bruts originaux ne sont pas publics. Avec les verrous des campagnes, des répertoires déjà reconnus et un emplacement de sortie neuf, exécuter les commandes suivantes. BASE désigne le répertoire baseline, SUITE la continuation 2.2, V22 et V30 les lectures publiques extraites. La dernière commande d’extraction exige cryptography 48.0.1. Utiliser un environnement Python vérifié.

~~~bash
set -euo pipefail
umask 077
work=$(mktemp -d)
python3 -I -B p14/audit.py "$V30" "$work/traces.json" --base "$BASE" --continuation "$SUITE"
cmp p14/traces.json "$work/traces.json"
python3 -I -B p3/extraire.py "$V30" "$BASE" "$SUITE" "$work/mesures.csv"
cmp p3/mesures.csv "$work/mesures.csv"
python3 -B p5/project.py "$V30" "$BASE" "$SUITE" "$V22" "$work/series.csv"
cmp p5/series.csv "$work/series.csv"
~~~

Pour P2, la lecture privée vérifie les entrées, la chaîne du journal et chaque résultat avec runner.replay, puis régénère les observations sur une destination neuve avec analyse/export25.py de 2.5. Comparer à export/acquisition/observations. Ne pas réouvrir une phase d’acquisition. Les sorties privées ne doivent pas être publiées.
