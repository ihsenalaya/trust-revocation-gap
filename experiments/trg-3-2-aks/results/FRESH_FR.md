# Contrôleur 3.2, présentation d’une ancienne autorisation avant expiration

**Verdict préétabli INCONCLUSIVE pour le défi global, PASS pour le contrôle des remplacements.** [Projection expurgée](fresh.json), [conditions du test](../p14/fresh/README.md) et [relecture descriptive complémentaire](../p14/fresh/describe.py).

Une seule tentative distincte sur le profil de référence `p4-b01-default`. Le [contrôle antérieur](restart3.json) présentait une autorisation déjà expirée après extinction. Le nouveau contrôle avance le redémarrage après relecture du retrait signé. Il s’agit du processus du contrôleur dans le même Pod, sur le backend B, sans webhook d’admission ou agent 3.2 intégré. Aucun doublon ajouté aux 88.

| Propriété vérifiée | Observation |
|---|---|
| Autorisation présentée | Renouvellement génération 7 signé, lu et précédemment engagé. Retrait génération 8. |
| Persistance du retrait après publication de la preuve | 895,826 à 919,039 ms |
| Redémarrage après fin de l’écriture de retrait | Demande de lancement à +405,816 ms |
| Première relecture après lancement | 104,544 ms |
| Première boucle après émission de l’ancien renouvellement | Borne haute 1 974,512 ms, marge d’horloge de 5 ms incluse |
| Durée du bail initial | 3 000 ms. Il restait au moins 1 025,488 ms à la fin de la première boucle. |
| Décision aux 16 observations | 16/16 REVOKED avec même génération, journal et ancre stables |
| Application | 9 observations failed, puis 7 applied. Aucun retour favorable observé sur l’artefact. |
| Extinction | 0 remplaçant observé. Confirmation Linux de 32,546 à 32,559 s depuis la publication de la preuve de retrait. |

Le lecteur initial exige que chacune des observations opérationnelles concorde avec l’état terminal. Le canal publié a changé d’état et de version de ressource. Le motif `scope-changed` reste donc enregistré. La réponse API et l’absence d’erreur du collecteur n’annulent pas cet écart. Aucune nouvelle tentative n’a été demandée.

La relecture après observation vérifie séparément le temps disponible, les générations et les identités. La dernière lecture failed débute à +28,562 s et la première lecture applied finit à +31,818 s depuis la fin de l’écriture du retrait. Ces deux instants donnent un encadrement large de la transition observée. La source a servi 14 requêtes après redémarrage. Seul le premier cycle est utilisé pour tester le délai de fraîcheur. On ne peut pas isoler l’effet du changement de génération de celui du refus de renouveler une autorisation après retrait.

Pour reproduire cette distinction à partir des deux sauvegardes privées, passer les mêmes arguments à `fresh.verify(*args)` et à `describe.describe(*args)` depuis le répertoire `p14/fresh`. La seconde commande conserve le premier verdict et produit des observations descriptives séparées. Elle refuse une substitution d’identité ou un retour à TRUSTED. Les 696 relevés du contrôleur donnent une étendue de 8 853 ns. Les données brutes, identités et motifs techniques individuels restent hors Git.
