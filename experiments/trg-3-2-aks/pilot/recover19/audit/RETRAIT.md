# Retrait des pilotes TCP C19 et C20

**Les droits des pilotes ont été retirés. Le détachement complet des liens eBPF reste indéterminé.** Les [empreintes et observations expurgées](withdrawal.json) relient la restauration des six modèles de déploiement de chaque essai aux reçus privés. Les fichiers d’inventaire et les journaux de retrait gardent leurs propres empreintes.

Dans C19, l’étape de retrait du permis avait réussi avant la fin du Pod de maintenance. La vérification du cgroup a ensuite rencontré un chemin absent. Le [contrôle de retrait C19](Complete19.ps1) exige le reçu antérieur et un nouvel inventaire du Pod arrêté.

Dans C20, le Pod de maintenance a atteint son échéance à 17 h 49 min 06 s UTC avant l’étape de retrait du permis. Le [contrôle ponctuel C20](clear20.sh) a réutilisé la même image sur le même nœud, sans capacité Linux ajoutée et avec le seul volume hôte du permis ciblé. Il a vérifié la sortie puis supprimé ce Pod par UID et version de ressource. La [vérification finale](Complete20.ps1) demande deux copies du journal et relit le [statut du Pod de maintenance](after_timeout20.py). Ces scripts contiennent des empreintes propres aux deux incidents. Ils ne sont pas des commandes de nettoyage génériques.

Une lecture après ces opérations a trouvé les trois espaces de noms des pilotes sans Pod. Aucun rôle ou lien de rôle sélectionné pour ces deux pilotes, aucun des deux couples de rôles et liens de rôles globaux et aucun webhook temporaire de validation ne subsistait dans le périmètre contrôlé. Les journaux de preuve restent conservés.

Le chemin de retrait avec conservation d’inventaire ne prouve ni la lecture des programmes ni la disparition des objets épinglés. L’arrêt du calcul ne vaut pas vérification de leur détachement. Aucun objet ne doit être retiré sur le seul critère de son chemin.
