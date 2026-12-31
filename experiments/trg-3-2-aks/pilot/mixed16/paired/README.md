# Deux contrastes de transport sur les mêmes nœuds

C16 est comparé à C14 sur A, C17 à C15 sur B. Les 864 créneaux par flux couvrent 216 s. Les trois rôles et les deux directions restent distincts. L’analyse retient les 480 créneaux programmés dans les 120 s suivant la borne haute signée du rétablissement. Une opération à moins de 5 ms d’une frontière, ou qui la chevauche, reste comptabilisée séparément. Les bornes de sensibilité attribuent successivement toutes les issues incertaines à un succès ou à un échec. La continuité d’origine depuis la décision, les retraits et le verdict intégré restent inchangés.

Le calendrier, les seuils et la logique de renouvellement sont communs. Les nouvelles identités, le journal, les images techniques restreintes aux nouveaux suffixes, la publication locale de l’autorisation et la sonde applicative changent ensemble. Une exécution par condition et par nœud ne permet aucune estimation de variance entre acquisitions. L’ordre fixe expose à une évolution de l’environnement.

## Rapprochement des preuves

Chaque référence est rejouée avec son propre lecteur dans un processus isolé, sans écriture sur les données antérieures. Le programme contrôle ses signatures, le reçu privé, les empreintes des doubles lectures historiques et les projections publiées, y compris les intersections des réceptions différées avec les échecs client. Les deux copies distantes des nouvelles captures et de leurs préfixes doivent avoir été relues par le responsable de campagne. La projection locale exige leurs quatre empreintes et le reçu replayed-mixed.json. Elle vérifie aussi la correspondance du nœud et de son démarrage et le renouvellement des identités.

Depuis ce répertoire, exécuter les contrôles suivants hors ligne. Adapter A et les quatre valeurs de relecture pour B. Les répertoires de sortie sont déterministes. Tout contenu existant différent est refusé.

~~~powershell
& $python -I -B test_pair.py --work $work
& $python -I -B project_idle.py A --work $work --copies $sha16a $sha16b --prefix $p16a $p16b
& $python -I -B deferred.py A --work $work --copies $sha16a $sha16b --prefix $p16a $p16b
~~~

## Recalcul sur les seules pièces publiques

Les manifestes des références dans idle32/paired sont épinglés. Une fois le contraste produit, ses tables agrégées se vérifient indépendamment des archives privées.

~~~powershell
& $python -I -B review.py A
& $python -I -B deferred.py A
& $python -I -B test_pair.py
~~~

Le fichier pair.csv conserve les deux décomptes par direction et mode. Les requêtes reçues après la réouverture peuvent recouper des expirations de délai. Un écho n’établit aucune exécution métier et un accusé d’activation ne suffit pas à démontrer le blocage. Seul le lecteur applicatif distinct traite les autorisations et décisions applicatives de C16 et C17. Aucune mesure applicative antérieure n’est imputée à C14 ou C15.
