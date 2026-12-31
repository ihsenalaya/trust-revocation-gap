# Renouvellement sur deux nœuds, pilote 3.2

Chaque contrôle est intra-nœud. Les nœuds A et B ont des journaux, objets d’évaluation, cibles et ancrages distincts. Les deux contrôles sont séquentiels, hors des 420 unités. Ils ne constituent pas deux clusters ou deux réplications indépendantes de la plateforme.

## Question et fenêtre

Le renouvellement d’une autorisation encore valide entraîne-t-il des interruptions ? Les images des deux pilotes existants, les huit flux TCP IPv4, le témoin, la cadence de quatre opérations par seconde et par flux, le délai de réponse de 180 ms et la garde temporelle de 5 ms sont conservés. Le plan prévoit 192 s de sondes, avec demande de révocation après 122 s et une queue prévue de 70 s. T0 est la décision effectivement relevée, distincte de l’ordre donné. Le lecteur exige plus de 120 s d’observations complètes par flux avant T0 pour l’export.

La première autorisation précède le démarrage du Pod et la distribution du plan. Ce délai est publié pour chaque nœud. Les compteurs signés avant la première opération ne démontrent pas la disponibilité applicative. La protection de la toute première communication reste donc à établir.

Les états signés permettent de séparer les fermetures Pending, les lectures indisponibles, les échéances et une ancienne autorisation encore observée après la persistance d’une génération ultérieure. Dans ce dernier cas, une autorisation est dite décalée si la borne supérieure de l’écriture de la génération suivante précède la borne inférieure du relevé de l’agent sur le même démarrage Linux. Cette observation ne démontre ni rejeu accepté ni transmission effective. Le lecteur refuse une régression de génération et vérifie les signatures, l’ordre, la liaison au conteneur et les compteurs.

## Résultat sur B

[Tableau et empreintes](published/B/overview.csv) · [Flux](published/B/streams.csv) · [Pertes avant retrait](published/B/interruptions.csv) · [Fermetures Pending](published/B/pending.csv) · [Diagnostics signés](published/B/diagnostics.csv) · [Manifeste](published/B/SHA256SUMS)

Le premier démarrage s’est interrompu avant les sondes. La commande explicite avait précédé de 648 ms le renouvellement automatique, puis la première lecture a suivi ce renouvellement. Ce dernier ne pouvait pas ouvrir à lui seul une autorisation depuis Unknown. La reprise a vérifié la même génération initiale signée, les identités et l’absence de cible, puis émis une nouvelle demande explicite unique après un renouvellement observé. Le journal signé atteste la première autorisation à la génération 2. Cette reprise ne corrige pas la course dans le producteur.

La première opération planifiée vient environ 127,1 s après cette autorisation. La fenêtre instrumentée contient 6 144 opérations. Avant T0, 54 des 1 968 opérations cible ont échoué au délai, contre aucune des 1 968 opérations témoins. Les 40 séries d’échecs par flux ont chacune été suivies d’une réponse réussie avant T0. Des flux simultanés peuvent subir la même interruption. Les 40 séries ne sont pas 40 expériences.

Sur 31 renouvellements de confiance persistés dans cette période et 132 échantillons de l’agent, six générations ont connu une fermeture Pending observée puis une réouverture de la même génération. Ces fermetures ont duré environ 254 à 272 ms. Les 24 opérations cible démarrées dans leurs bornes strictes ont échoué au délai, dont 12 avec une réponse néanmoins observée. Le témoin a réussi les 24 opérations correspondantes. Les 30 autres échecs ne peuvent pas être affectés à ces fenêtres par ce critère. Avant T0, quatre échantillons ont signalé une lecture indisponible. Aucun ne présente de bail expiré. Un échantillon porte une autorisation décalée. Les dix autres épisodes Pending sont antérieurs aux sondes. Les cellules applicatives y sont laissées vides.

Après la décision de révocation, quatre opérations cible sur 1 104 ont encore abouti. Les quatre étaient achevées avant l’activation locale. Une première perte est observable dès +473,818 ms. La réception locale se situe vers +925,020 ms et l’activation locale dans l’intervalle +940,354 à +940,364 ms. Le début commun des refus stables se situe à +1 043,831 ms et la confirmation à +2 224,466 ms. Les opérations engagées après cette activation comptent 0 succès cible sur 1 088, contre 1 088 sur 1 088 chez le témoin. Une écriture TCP locale sur une connexion persistante ne prouve pas une réception distante.

**La disponibilité avant retrait échoue et le verdict global reste inconclusif.** Les pertes antérieures à l’activation, les protections Cilium et Kubernetes concurrentes, les classes de paquets incomplètes, l’absence de trace Hubble par paquet, de preuve CRI continue et de contrôle de restauration après retrait limitent l’attribution. Le délai jusqu’au début du refus stable dépasse la cible de 1 s sur ce pilote. Les temps de sonde restent soumis à la cadence de 250 ms, aux délais de réponse et à la garde d’horloge.

## Lecture des tableaux

- Les temps sont exprimés en nanosecondes. Les colonnes T1 à T4 sont relatives à T0. T3 correspond à l’opération après T2, tandis que le premier échec observé par flux peut être antérieur. T4 est daté au début de la séquence ensuite confirmée. T4 peut donc précéder le résultat horodaté d’un timeout.
- Les groupes avant T0 et après T2 sont stricts, avec la garde du protocole. Les opérations restantes sont dans la transition. Une série de pertes est mesurée par flux à partir de la première tentative infructueuse jusqu’au résultat de la première réussite suivante. Une censure laisse la durée manquante.
- Les compteurs globaux du témoin concernent les 192 s. Les refus attendus après T2 appartiennent au dénominateur de la cible. Ils ne sont pas assimilés à des échecs de disponibilité avant T0.
- Chaque épisode Pending occupe une ligne pour la cible et une pour le témoin. Compter les générations distinctes, sans additionner ces lignes. Une réponse arrivée après 180 ms n’est pas un succès. Les colonnes de temps des diagnostics sont relatives à la première émission planifiée, avec des valeurs négatives pour la préparation.
- Les empreintes lient les tableaux aux archives, aux préfixes et aux reçus privés canoniques. Les vérifications de contenu nécessitent les pièces privées légitimes. Les tables seules ne suffisent pas à les rejouer.

## Exploitation et rejeu

Les scripts Python lisent la copie privée déjà vérifiée. Aucune commande Azure n’est lancée par ces scripts. Les fonctions PowerShell dépendent du transport privé autorisé et exigent le bon contexte. Les trois namespaces, les images épinglées, le webhook borné au namespace du pilote et les rôles minimaux ne sont pas élargis. Aucune clé n’est incluse dans cette arborescence.

- B utilise le préfixe de la seconde cible de C09. La reprise locale de prepare.py exige le reçu scellé d’un arrêt avant ouverture et des hachages de code précis. Elle conserve log-start et génère une reprise distincte. Un nouvel appel en présence des sorties est refusé. La fermeture utilise le pilote second/Close09.ps1 et la restauration des six modèles via second/restore.sh après retrait vérifié des accès.
- A prend pour point de départ le retrait de génération 233 de C08. Le rendu de launch10.py vérifie aussi la dernière révocation signée de B, les modèles restaurés à zéro, les politiques et les identités. Seules les projections opérationnelles de A peuvent être remplacées après test de leur contenu, UID et version. L’ancienne projection est incluse dans la base scellée. Le journal des décisions reste intact. Le script Close10.ps1 vérifie les pièces et retire les accès sous contrôle d’identité. Une conservation de points d’attachement qui n’ont pas pu être retirés est signalée comme non certifiée.
- Dans les deux cas, les étapes de fermeture exigent les empreintes des doubles relectures du bloc correspondant. Aucun rejeu automatique d’un résultat défavorable ou ambigu. En cas d’interruption du transport, conserver l’archive et vérifier l’état réel avant toute mutation.

Sous Python avec cryptography, les commandes de lecture sont les suivantes. Les valeurs des empreintes viennent des deux relectures distantes de chaque objet. Pour chaque contrôle, enregistrer la sortie JSON brute du lecteur dans le fichier privé `replayed120.json` sous le répertoire de la tentative. Le programme public.py compare ce reçu à un nouveau calcul sur les preuves.

    python -E -P -B replay.py "$B" --copies "$A1" "$A2" --prefix "$P1" "$P2"
    python -E -P -B replay10.py "$A" --copies "$A3" "$A4" --prefix "$P3" "$P4"
    python -E -P -B public.py "$B" --copies "$A1" "$A2" --prefix "$P1" "$P2" --out "$EXPORT"
    python -E -P -B public.py "$A" --copies "$A3" "$A4" --prefix "$P3" "$P4" --out "$EXPORT"
    python -E -P -B test_local.py
    (cd published/B && sha256sum --quiet -c SHA256SUMS)
