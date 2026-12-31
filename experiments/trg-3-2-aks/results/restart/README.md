# Après redémarrage, terminaison confirmée et délai non résolu

Sur le contrôle supplémentaire **p4-b01-default**, la [tentative vérifiée](observed.json) succède à une interruption technique avant intervention. Le contrôle distinct de l’écart d’horloge est revenu dans la limite de 5 ms, puis l’acquisition a satisfait son propre contrôle complet. Les deux copies ont été relues. La procédure de [reprise](../../p14/fast2/REPRISE.md) lie les trois empreintes. L’incident et ce contrôle ne modifient aucun des 88 résultats.

**Remplacement, PASS.** Aucun nouveau Pod ou processus associé n’a été observé. La présence Linux se termine dans la fenêtre instrumentée. Le canal aboutit à REVOKED/applied. Les seules actions de réduction de réplicas ont suffi dans ce cas, sans appel d’éviction. On ne peut donc pas valider le traitement d’une erreur d’éviction avec cette répétition.

**Redémarrage et délai, INCONCLUSIVE.** À la reprise, l’état de retrait initial était encore failed. Dans les 16 lectures suivantes, 10 indiquent pending et 6 applied. Deux PUT du canal ont été observés après le redémarrage. Le dernier arrive entre 33,018 et 33,034 s depuis la décision. Le contrôle précédent [Fast01](../drain/README.md) donnait 32,26 à 32,29 s. La réduction du délai n’est pas observée. Le filtre strict de stabilité exige une portée inchangée et le contrôle de terminaison une publication initiale conforme. Les deux conditions n’ont pas été établies. Le comparateur automatique refuse donc la qualification. Aucun échec n’a été converti en succès.

Les bornes indiquent l’incertitude temporelle. Un résultat sur un seul profil ne démontre ni sa fréquence ni la cause du délai dans les autres profils. La période de grâce Kubernetes reste inchangée.
