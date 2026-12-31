# Avenant ciblé 393

A392 a mesuré 49,822 ms de la borne haute de carte à la prise en compte de l'avis et deux dépassements après activation à la cadence de 20 ms. B392 n'en a pas présenté. Les mesures situent l'attente de l'agent entre la relecture de la carte et l'envoi. Le chemin contient la persistance du rapport et de son index. Sans trace système, la part propre du stockage n'est pas mesurée.

Une exécution par nœud, A393 puis B393. Conserver l'ensemble des conditions, critères et délais de [391](PLAN.md) et la sonde de [392](PLAN392.md). Modification unique dans [notify_early.py](notify_early.py). Après décision persistée, contrôles d'identité et de fraîcheur, mise à jour et relecture de la carte, l'agent notifie le choix de connexion avant de persister son rapport final. L'avis lié à la génération actuelle porte sa propre signature et l'empreinte de la décision. Il ne modifie aucun droit. La réautorisation est déjà effective au moment de ce choix. Le refus et la première autorisation ne changent pas.

L'agent appelle systématiquement l'écriture du rapport à la sortie du bloc, y compris si l'envoi échoue. La tentative exige toujours les trois rapports signés et vérifiés et leur ordre prescrit. L'arrêt brutal du processus entre avis et écriture reste une limite de preuve et rendrait la tentative non vérifiable. Les effets réseau et le retour effectif de la connexion primaire restent mesurés indépendamment. Le critère principal, les deux fenêtres, l'absence de rejeu et les délais de 180 et 200 ms restent identiques. Ne pas répéter un résultat défavorable.

SHA-256 de l'exécutable `956e21f12ae88b06fb40596bd99671e7f1de33f0274d8de4f33eae6ac19e58bb`. Image exécutante attendue `sha256:a602a41ab692bc67c3c04228316d9e310391b3ea5078f0558d2d5575724df382`.
