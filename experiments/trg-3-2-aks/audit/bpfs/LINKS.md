# Contrôle des liens TRG de C21 et C22

Le contrôle [Links.ps1](Links.ps1) intervient hors de la fenêtre chronométrée. Chaque lecture prend deux échantillons espacés de 200 ms. Le lecteur ne voit en lecture seule que le sous-répertoire bpffs du pilote. Il ne consulte que les six noms du Pod cible. Il n’énumère ni les objets du système ni ceux de Cilium. Les trois opérations noyau utilisées sont la réouverture d’une épingle, l’examen des métadonnées d’un descripteur et la lecture du bail. Le conteneur ne dispose que de BPF, sans jeton Kubernetes ni accès au socket du runtime.

Le premier relevé rapproche les identifiants des programmes des deux liens, leurs directions, leurs deux cartes et le cgroup de la cible. La carte d’autorisation doit concorder avec le démarrage du nœud, le Pod, le workload, le digest et l’évaluation de confiance. Les identifiants restent privés. Le relevé suivant distingue la disparition du chemin, la présence de liens détachés et la persistance d’un attachement. Une observation de chemins absents seule ne certifie pas la disparition d’un programme.

## Retrait après refus du chemin natif

Le [chemin natif](../../pilot/direct/progfix.py) nomme l’étape `retire.cgroup_not_empty` avant la lecture du répertoire cgroup. Un code ENOENT lors de cette lecture ne démontre ni sa vacance ni la présence de processus. L’outil distinct [Release.ps1](Release.ps1) refuse tout autre motif et conserve intégralement les reçus de la procédure native. L’inventaire et le constat de rétention précèdent l’opération distincte.

Le [vérificateur](verify_release.py) exige la relecture des deux copies du lot, de l’instantané et de l’inventaire, la signature du retrait final et la chaîne signée de l’agent. Il exige le même Pod de maintenance et les mêmes objets dans deux relevés, d’abord attachés au cgroup signé puis tous deux détachés. Le bail doit avoir `Grant=0` et `Pending=0`. L’absence de Pod, le refus signé ou un lien isolé ne suffisent jamais à autoriser la suppression.

La commande sans `-Apply` prépare seulement les contrôles privés. En mode `-Apply`, après retrait des droits d’essai, elle exige entre autres la vacance des trois espaces, le journal inchangé et le Deployment de la cible à zéro. Le montage en écriture se limite au seul répertoire UID de la cible. La [libération](remove_six.py) revérifie les six noms, leurs inodes, l’empreinte d’inventaire, les identifiants des liens, programmes et cartes, le démarrage, le bail, sa génération et son rattachement au runtime. Aucun appel de détachement, modification de carte ou accès par ID global n’est prévu. Le retrait enlève uniquement les six noms déjà détachés. Il conserve les répertoires vides, les reçus et toutes les données d’expérience.

Le retrait est séquentiel. Une interruption doit conserver le point d’arrêt et interdire une nouvelle tentative automatique. Même en cas de succès, ce contrôle ne démontre pas qu’un autre processus ne conserve aucun descripteur ouvert. Il suppose qu’aucun administrateur extérieur ne modifie les entrées entre leur contrôle et leur suppression. L’absence de références noyau étrangères n’est pas évaluée.

## Rejeu

Les [tests hors ligne](test_links.py) utilisent exclusivement des métadonnées synthétiques et ne lancent aucun programme eBPF. Les preuves exactes d’identité et la relecture des signatures restent privées. Les résultats d’acquisition et tout verdict de nettoyage sont séparés.
