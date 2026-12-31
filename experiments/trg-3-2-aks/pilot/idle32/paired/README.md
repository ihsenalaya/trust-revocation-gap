# Comparaison de la réouverture des connexions TCP

Une paire associe deux essais sur un même nœud. A compare C11 à C14 et B compare C13 à C15. Les premiers essais utilisent Renewal3 sur les journaux antérieurs. C14 et C15 utilisent la sonde idle01, de nouveaux journaux, de nouvelles clés et de nouvelles identités de charge et d’évaluation. L’essai C12 reste une interruption avant distribution, attestée dans la [comparaison précédente](../../retry12/paired/COMPARAISON.md). Le changement simultané de plusieurs composants et l’ordre fixe interdisent d’attribuer l’écart à une cause unique.

Un dossier inputs-A ou inputs-B n’est produit qu’après vérification des deux bras concernés. Un nœud sans nouvelle acquisition vérifiée ne contribue à aucun dénominateur.

## Fenêtre et interprétation

Le protocole conserve les 216 s, la période de 250 ms, la limite de réponse de 180 ms et la marge temporelle de 5 ms. Pour chaque branche, le lecteur isole une fenêtre de 120 s à compter de la borne haute signée de la réautorisation. Le début et la fin sont fixés avant l’examen des réponses. Le premier créneau est le premier départ prévu au moins égal à cette borne. Les 480 créneaux par flux sont retenus au calendrier. Seuls les échanges dont le départ réel et le résultat client sont strictement dans la fenêtre réduite de la marge à chaque extrémité contribuent à la proportion centrale. Les autres figurent sous edge et edge_failed. Une activation manquante ou un retrait final trop précoce donne une fenêtre indéterminée.

Les bornes de sensibilité aux frontières comptent alternativement tous les créneaux exclus comme réussites ou comme échecs. Elles décrivent l’incertitude de classement temporel. Un résultat négatif de change_pp indique une baisse du taux d’échec avec idle01. Les 960 créneaux d’une cellule agrègent les deux directions dans une seule acquisition. Une même perturbation peut toucher de nombreuses séquences et plusieurs flux. Aucun intervalle binomial supposant des requêtes indépendantes n’est fourni.

Les colonnes decision, active et legacy rappellent les fenêtres historiques depuis la décision, depuis son activation et pendant les 120 s prévues entre 121 et 1 s avant le retrait final. Les renouvellements confirmés sont ceux du lecteur précédent sur l’intégralité de la période entre la décision de rétablissement et le dernier retrait. La génération explicite de réouverture est exclue du décompte de 31.

## Contenu des sorties

* **modes.csv** détaille les dénominateurs par mode et rôle. Un créneau closed sans émission reste un échec de disponibilité. Il ne répond jamais au critère de refus réseau.
* **timings.csv** conserve les huit directions et modes par acquisition. Les délais T3, T4 et les derniers envois ou réponses sont relatifs à la décision finale. Le signe négatif signifie que l’événement précède cette décision. Le dernier envoi réussi est associé à une opération achevée dans les délais. Une réponse arrivée plus tard peut suivre un échec client déjà déclaré.
* **markers.csv** indique les trois transitions depuis l’origine du plan. Les intervalles T2 de chaque ligne sont relatifs à la décision correspondante. **recovery.csv** donne la première réussite et les intervalles de refus observés pendant le retrait temporaire. **listeners.csv** conserve les fins de session serveur identifiables, en temps relatif.
* **controls.csv** et **renewals.csv** rappellent les verdicts, la surveillance et les décisions. T4 exige cinq pertes compatibles sur au moins une seconde par flux de la cible. Sa valeur commune utilise le plus tardif des quatre débuts et la plus tardive des quatre confirmations. Les quatre flux témoins restent séparés.
* Les écritures sous retrait sont examinées en temps monotone sur le même démarrage de nœud. Sont distinguées réception sous refus, réception après réouverture, réponse émise et réponse reçue par le client. Les messages qui arrivent après l’échec client ne créditent aucune réussite. Ces journaux montrent des échanges TCP et aucune transaction métier instrumentée. Les champs vides marquent une observation absente ou inapplicable.

### Deux comptages des arrivées différées

Le champ deferred de recovery.csv conserve le calcul historique. Le départ doit suivre la borne haute du retrait temporaire et le premier résultat du client doit précéder la **décision** de rétablissement, marges de 5 ms incluses. Le serveur reçoit ensuite la requête après cette décision. Le champ received_after_reopening de timings.csv porte sur les écritures encadrées strictement entre les **activations** locales du retrait et de la réouverture. Le serveur reçoit ensuite la requête après la borne haute d’activation de la réouverture. Ces populations peuvent différer même quand les deux calculs sont exacts.

Sur A, C14 donne 96 réceptions différées au premier sens et 104 au second. Parmi ces 104 réceptions, 102 suivent une expiration du client et deux conduisent à un écho TCP dans les délais. Les deux opérations de séquence 91, une par sens, ont été écrites environ 38 ms avant la réouverture et ont reçu leur écho environ 93 ms après. Elles ne démontrent aucune acceptation métier. Les 106 réponses persistantes après expiration sur l’ensemble de l’essai incluent donc quatre réponses hors de ces 104 séquences. Au retrait final, 496 des 544 créneaux persistants présentent le motif de perte réseau, deux envois expirent et 46 créneaux correspondent à une socket déjà fermée. Le début de T4 peut précéder T3 car la série stable est datée rétrospectivement à partir du début de la première tentative, tandis que T3 est daté à la constatation de la perte.

## Recalcul

Le lecteur public Python 3.12 vérifie les empreintes des tableaux, les dénominateurs, les chronologies et les égalités entre agrégats. Les commandes suivantes s’exécutent depuis ce répertoire, uniquement pour les dossiers présents.

~~~sh
python3 -I -B review.py A
python3 -I -B review.py B
python3 -I -B deferred.py A
python3 -I -B deferred.py B
python3 -I -B test_pair.py
~~~

La projection privée exige les archives, le vérificateur de signatures, les reçus de rejeu et les empreintes des relectures indépendantes. Les références C11 et C13 sont recalculées depuis les originaux et rapprochées octet pour octet des publications précédentes. Les empreintes de ces doubles lectures historiques sont celles déjà publiées. Un contrôle local ne constitue pas une nouvelle relecture distante. Les deux commandes de projection suivantes ne doivent être lancées qu’avec les empreintes réellement reçues. Toute sortie préexistante doit être identique.

~~~powershell
& $python -I -B test_pair.py --work $work
& $python -I -B project_idle.py A --work $work --copies $sha14a $sha14b --prefix $p14a $p14b
& $python -I -B project_idle.py B --work $work --copies $sha15a $sha15b --prefix $p15a $p15b
& $python -I -B deferred.py A --work $work --copies $sha14a $sha14b --prefix $p14a $p14b
& $python -I -B deferred.py B --work $work --copies $sha15a $sha15b --prefix $p15a $p15b
~~~

Par défaut, le reçu initial s’appelle replayed-live.json et celui de la sonde idle01 replayed-idle.json. L’option --receipt replayed-live.json permet de reprendre le nom historique pour le second reçu. Le contenu doit toujours correspondre au nouveau rejeu signé et à l’empreinte du préfixe.

Le complément deferred.py utilise les séquences et leurs messages complets pour rapprocher les arrivées différées du résultat client et de l’éventuel écho. Le fichier joins.csv ne publie que les décomptes par flux. Les opérations différées et les expirations sont deux ensembles qui peuvent se chevaucher partiellement.
