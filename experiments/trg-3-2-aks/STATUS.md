# TRG 3.2 sur AKS

<!-- suivi-c14 -->
## Suivi du 31 décembre 2026

**Nouvelle session du 31 décembre.** Après [l’arrêt de 18 h 29 UTC](audit/next/README.md), Azure a redémarré le cluster avec deux nouvelles instances du même pool. [Contrôle eBPF avant C21](audit/bpfs/r01.json) · 22 chemins TRG absents sur chacun des deux nœuds actuels. Le détachement sur les anciennes instances reste indéterminé.

[Vue d’ensemble des expériences, des corrections et de leurs limites](results/AVANCEMENT_FR.md)

| Série | Périmètre | Preuves vérifiées | Ce qui reste à établir |
|---|---|---|---|
| [Adaptive88G h09](results/hg07/h09.md) | 2/2 hors campagne avec h07 | 12/12 à 10 s, 0/148 intervalles > 9 s. Pic de 116 GET sur 60 s | G plus lent que E sur High et Medium. Low plus rapide que HG. |
| [C21, réautorisation sur A](pilot/reauth21/audit/C21/README.md) | 1/2, hors campagne | 686,954–686,960 ms. 102/102 différés refusés. [Deux liens détachés et six objets retirés](audit/bpfs/C21.json) | Continuité FAIL, verdict global INCONCLUSIVE. 90/2 136 incohérences de génération pendant les renouvellements. |
| [Adaptive88G h07](results/hg07/h07.md) | 1 bras hors campagne | 12/12 à 10 s, 0/152 intervalles > 9 s. Pic de 116 GET sur 60 s | Medium plus rapide que E et F mais plus lent que HG. High plus lent que F. |
| [Renewal3 précédent](pilot/retry12/paired/COMPARAISON.md) | C11 et C13 | 2/2, contre-exemples conservés | La fermeture de la connexion persistante avant réautorisation empêche d’attribuer tous les refus au réseau. |
| [Renewal3 avec idle01](pilot/idle32/images.json) | C14 et C15 | [C14 sur A](pilot/idle32/paired/A/LECTURE.md) et [C15 sur B](pilot/idle32/paired/B/LECTURE.md) vérifiés | Continuité FAIL sur les deux nœuds, arrivées TCP différées, une indisponibilité sur B |
| [Contrôle applicatif](pilot/mixed16/README.md) | C16 et C17 | [A](pilot/mixed16/app/C16/README.md) et [B](pilot/mixed16/app/C17/README.md), 192/192 différés refusés | 8/3 840 échéances manquées, aucun différé de moins de 180 ms pour départager les causes |
| [Relecture anticipée](pilot/mixed16/resume18/audit/C18/README.md) | C18 sur B | 80/80 différés refusés, 11/1 920 échéances de reprise manquées | Aucun déclenchement observé. Gain de la relecture inconnu. |
| [Reprise à deux voies sur A](pilot/recover19/audit/C19/README.md) | C19 | 1 920/1 920 après activation, 2/2 anciennes générations encore fraîches refusées | 12 échecs avant activation, +10,64 % de CPU des sondes |
| [Reprise à deux voies sur B](pilot/recover19/audit/C20/README.md) | C20 | 1 920/1 920 après activation, 104/104 différés refusés, 2/2 défis réussis | 10 échanges hors délai et 2 refus à temps avant activation, +11,03 % de CPU des sondes face à C17 |
| [HTTP05 et H5-Pool](neuvector/http05/retry/README.md) | 6 paires avec retrait, 2 témoins | [08/08 paires homogènes vérifiées](results/h5pairs/SYNTHESE_FR.md), rangs 01 à 08. [02 mixte](results/nominal05x/h5x-02.csv) hors compteur | [Délais et coûts](results/h5pairs/LECTURE_FR.md) · 1 dépassement de la cible d’une seconde pour TRG, perte de sélectivité dans les 6 retraits NeuVector. Attribution par paquet indéterminée. |
| [IngressNightmare](pilot/bg/recheck19/README.md) | 2 pilotes | NOT_RUN | Aucun nœud jetable attesté et isolement des métadonnées non démontré |

Les rubriques ci-dessous préservent les étapes antérieures. Leurs dénominateurs ne sont pas cumulés.
<!-- fin-suivi-c14 -->

Développement distinct de la [campagne TRG 3.1 sur 88 positions](https://github.com/ihsenalaya/trust-revocation-gap/tree/experiments/trg-3-1-aks/experiments/trg-3-1-aks/direct88). Base de code `257c97d699c872462b89d22382dfb49f6d954471`. Aucune position 3.1 n'est attribuée à 3.2.

- [Décision et admission](controller/README.md). L'autorité de décision du contrôleur signe après évaluation de la source. Le registre de génération persiste hors du namespace des charges.
- [Agent](agent/README.md). L'agent relie le cgroup du Pod et celui du conteneur à l'autorisation et au journal. Le retrait persiste. Les deux constructions Linux et les tests logiciels ne prouvent pas le comportement dans le noyau AKS.
- [Qualification noyau](kernel/README.md). Qualification effectuée sur les deux nœuds, après correction de la lecture des métadonnées des liens. Aucune conclusion réseau à partir des seuls attachements.

## Origine et périmètre

La branche publique [RuntimeGuard](https://github.com/ihsenalaya/runtimeguard/tree/0692cde338d7b581f6e80d60eb7f8129573cd0d9/experiments/RQ4) contient des données. Aucun fichier Go, C, Rust ou Python du moteur n'y est publié à ce SHA. Réutilisation des critères observables de RQ4-UID, RQ4-REPLAY, RQ4-FRESH et RQ4-RECREATE. En particulier, conserver le refus après redémarrage, refuser une association à une ancienne identité, distinguer la fraîcheur de l'autorisation et celle du rapport, garder la preuve du Pod antérieur. Aucune reprise de mesures ou prétention de réutilisation binaire.

## Mesures AKS du 30 décembre 2026 UTC

La [campagne principale](https://github.com/ihsenalaya/trust-revocation-gap/blob/07da02f0c5da616bfb29057d365ca64c247cfd27/experiments/trg-3-1-aks/direct88/BILAN_AKS.md) est documentée sur **88/88**. P1 10/10, P2 8/8, P3 32/32, P4 18/18 et P5 20/20. Les six cas défavorables P1 et trois P4 restent dans ce décompte. Les 420 unités kind restent séparées. La complétude du registre AKS ne prouve ni l’attribution de tous les refus P2 ni la fraîcheur de toutes les lectures P5.

| Validation supplémentaire distincte | Réalisé | Conclusion vérifiable |
|---|---:|---|
| [P1/P4 B](results/P14_FR.md) | 8/8 et 1/1 indépendant | Aucun remplacement observé, 9 fins Linux confirmées, aucune éviction additionnelle nécessaire |
| [P3 B](results/P3_FR.md) | 4/4 vagues | 320/320 confirmations API, 316/320 canaux prouvés avant 60 s, 319/320 appliqués au dernier relevé. Critère conjoint atteint dans 2/4 vagues |
| [Redémarrage](results/restart3.json) | 1 recevable sur 3 tentatives techniques | Cinq présentations de la preuve antérieure, retrait maintenu après redémarrage du processus dans le même Pod |
| [Deux lectures du journal signé](results/reader.json) | 2/2 lecteurs dans deux Pods distincts | Rejeu refusé. L’autorisation ancienne était aussi expirée. Admission réelle d’un Pod via le webhook 3.2 non mesurée |
| [Qualification des liens](kernel/README.md) | 2/2 nœuds, après deux refus instrumentaux | Liens entrants et sortants contrôlés sur le cgroup de la cible |
| [Trafic TCP IPv4](results/TCP_FR.md) | 2/2 calibrations locales | 112/112 essais de communication entièrement dans la fenêtre interdite sans succès. 160/160 contrôles réussis. 60 envois persistants reçus après la levée |
| Agent complet 3.2 et contrôle des recréations | NOT_RUN | La calibration utilise l’ELF 3.1 dans un cgroup feuille. Pas de preuve de la chaîne complète admission, parent du Pod, cgroup enfant, crash et nouvelle instance |
| [NeuVector](neuvector/HTTP.md) | 0/16 bras | Aucune paire publiable, voir les [obstacles](VERIFICATION.md) |
| [IngressNightmare](VERIFICATION.md) | 0/2 pilotes | Contrôles de signature Kyverno et d’isolation distincts. Aucune conclusion sur la continuité d'une bascule |

### Incidents conservés

Le [premier redémarrage](results/restart.json) reste inconclusif après interruption d’une lecture. La [première reprise](p14/restart2.md) a produit une discordance entre l'horloge archivée et le calcul du collecteur. Le [correctif suivant](p14/restart3.md) attend la fin du fil de mesure. Le dernier échantillon fait partie des 695 contrôlés. L'ancienne preuve présentée était signée et antérieure au retrait. Rien n'indique qu'elle ait elle-même déjà été acceptée avant le redémarrage. Cette expérience ne couvre pas une perte du stockage du journal ni un redémarrage de nœud.

Les deux premiers contrôles eBPF sont conservés sur les [nœuds 1](kernel/trg32-leaf-a-01.json) et [2](kernel/trg32-leaf-b-01.json). La correction de lecture est vérifiée sur les [nœuds 1](kernel/trg32-leaf-a-02.json) et [2](kernel/trg32-leaf-b-02.json). Sur le premier nœud le transfert TCP initial a échoué. Les journaux d’origine ont été récupérés avant retrait des Pods. Le code de sortie initial du transfert reste inconnu.

### Vérification publique

Depuis ce dossier, utiliser les deux commandes suivantes pour vérifier les empreintes des synthèses et recalculer les effectifs. Les deux copies brutes sont privées. Le contrôle public ne peut donc pas réauthentifier leur contenu.

```sh
(cd results && sha256sum --quiet -c SHA256SUMS)
python3 -I -B results/check.py
```

[Registre P1/P4](results/p14.csv) · [Registre P3](results/p3.csv) · [Périmètre, arrêt et intégrité](VERIFICATION.md)

## Contrôles supplémentaires du 31 décembre 2026 UTC

**[Deux vagues correctives à 80 cibles](results/retry/README.md)**. Les deux atteignent 80/80 confirmations API et 80/80 canaux avant 60 secondes. Les contrôles portent sur 18 réponses 201 et 44 conflits 409 initiaux. Une reprise a été exécutée, sur le rang 15. La médiane d’attente baisse dans les deux vagues, le CPU du contrôleur augmente. [Comparaison](results/retry/comparison.csv) · [Détail des 160 horodatages](results/retry/). Aucun ajout au dénominateur principal.

**[Sessions TCP et générations](results/generation/README.md)**. Deux nœuds, 480/480 créneaux, 160/160 échanges témoins réussis. Les livraisons différées observées passent de 60 à 0 avec coopération applicative. Les quatre rejeux volontaires sont bien arrivés et aucune opération associée n’a été exécutée. Le contrôle utilise une décision locale. [CSV](results/generation/comparison.csv).

[État de l’isolation Blue-Green](audit/current/README.md). La lecture des règles est possible, la portée du filtrage au nœud reste à établir. Aucun lancement des images historiques.

**[Redémarrage et bail encore frais](results/FRESH_FR.md)**. Ancienne génération 7 présentée après retrait 8. Aucun rétablissement de la confiance observé, aucun remplacement. Le verdict du défi global reste indéterminé, avec neuf lectures opérationnelles failed puis sept applied. Ce contrôle hors série ne qualifie pas le pilote complet.

**[Bilan et reprise](results/AKS_32R_FR.md)**. Aucun pilote intégré, aucune paire NeuVector et aucun pilote Blue-Green qualifiés. [Arrêt du cluster et de son pool confirmé](audit/current/stop.json). Run Command désactivé, accès temporaires retirés. Vérification des projections avec `python3 -I -B results/review32r.py`.

**[Terminaison après redémarrage, essai v32fast01](results/drain/README.md)**. Après reprise, 9 observations pending remplacent les 9 observations failed, puis 7 applied. Aucun remplacement observé. L’écriture finale ne s’accélère pas. Les deux verdicts du défi historique restent indéterminés. Deux répliques vérifiées, aucun ajout aux 88.

**[Adaptive88B, reprise HG 05](results/low/README.md)**. Deux copies vérifiées. Les intervalles Low supérieurs à τ passent de 27/52 à 0/54. Les 218 GET de source dépassent le budget de 216. Contrôle séparé des 88, sans conclusion de gain à coût égal.

**P3, CPU sur AKS.** [Deux vagues supplémentaires](results/cpu/README.md) respectent les deux critères à 60 s. Le temps CPU diminue et la mémoire progresse. La convergence ralentit de 4,18 et 4,54 s. Ces essais restent hors des 88.

**Blue-Green.** [Relecture de l’isolation](pilot/bg/README.md) et deux nœuds contrôlés à 08 h 20 UTC. Aucun ne répond au sélecteur du banc jetable. L’isolement de l’identité cloud et du nœud hôte reste indéterminé. Les deux pilotes historiques sont NOT_RUN. Aucun délai de bascule ni aucune continuité HTTP ne sont déductibles.

**Adaptive88D.** [HG 05 à 180 GET/min](results/capped/README.md), les plafonds sont respectés mais deux intervalles Low dépassent encore τ sur 53. L’effet est partiel.

**P2.** [Contrôle HTTP intra-nœud](results/intervention/README.md) après correction de la lecture des étiquettes. Perte sélective réversible observée. Le lien individuel paquet → règle et l’application par TRG ne sont pas démontrés par ce contrôle.

**TCP, contrôleur et filtre dans le cgroup de la sonde.** [Deux contrôles AKS](results/link/README.md). Les témoins réussissent 320/320. Les 61 messages persistants différés reçus par le témoin sont acceptés après réautorisation. Le critère applicatif échoue. Le webhook reste à qualifier séparément.

**Adaptive88E.** [HG 05](results/advance/README.md) passe les contrôles de fraîcheur et de coût. Le délai High augmente. Ce contrôle est distinct des 88, et ne suffit pas à valider les autres stimuli.

**Adaptive88E.** [h06](results/advance/h06.csv), dépassements sur les intervalles mesurés. High 0/96 (max 3,558 s), Medium 0/68 (max 4,612 s), Low 0/56 (max 5,949 s). Lectures source sur 72 s, 208. Les pics sur la trace complète sont de 180 en 60 s et de 214 en 72 s.

**Redémarrage.** [Contrôle p4-b01-default](results/restart/README.md) après reprise technique. Aucune nouvelle instance observée. Le canal atteint applied. La réduction du délai n'est pas démontrée et la qualification stricte reste indéterminée.

**Adaptive88E.** [h07](results/advance/h07.csv), dépassements sur les intervalles mesurés. High 0/68 (max 4,871 s), Medium 0/48 (max 6,888 s), Low 0/36 (max 8,663 s). Lectures source sur 72 s, 140. Les pics sur la trace complète sont de 119 en 60 s et de 144 en 72 s.

**TCP sur les deux nœuds, [fresh-1](results/fresh/README.md).** Les récepteurs coopératifs refusent les 118 messages différés livrés, dont 59 sortants. Reprise entrante persistante dans les 130 ms pour 57/58 demandes, contre 32/63. Un dépassement subsiste. Les témoins réussissent 320/320 requêtes.

**Adaptive88E.** [h08](results/advance/h08.csv), dépassements sur les intervalles mesurés. High 0/99 (max 3,833 s), Medium 0/68 (max 4,851 s), Low 0/56 (max 5,690 s). Lectures source sur 72 s, 211. Les pics sur la trace complète sont de 180 en 60 s et de 214 en 72 s.

**[Contre-exemple fresh-2](results/resume2/README.md).** La lecture continue ne corrige pas la reprise TCP entrante. Aucune des 57 demandes sur les connexions initiales n’obtient de réponse en 130 ms, tandis que les 114 demandes sur de nouvelles connexions aboutissent. Les deux récepteurs n’ont accepté aucune des 63 trames sortantes différées.

**Adaptive88E.** [h09](results/advance/h09.csv), dépassements sur les intervalles mesurés. High 0/65 (max 4,814 s), Medium 0/48 (max 6,941 s), Low 0/36 (max 8,626 s). Lectures source sur 72 s, 137. Les pics sur la trace complète sont de 120 en 60 s et de 144 en 72 s.

**[Génération encore valide dans le temps](results/livegen/README.md).** Sur les deux nœuds, quatre refus de génération obsolète, quatre acceptations courantes. Marge minimale de 129,315 ms avant expiration du message. Contrôle applicatif sur TCP, journal signé de laboratoire.

**[Pilote avec agent hôte](pilot/direct/C05.md).** La reprise C04 après l’échec de C03 s’arrête pendant `sync.acquire` avec `errno=1`. Le contrôleur a publié sa décision, le marqueur d’autorisation de la cible reste absent. Aucun délai d’isolation ne peut en être déduit. Les deux archives concordent. Les accès Kubernetes temporaires ont été retirés. L’inventaire en lecture seule confirme que les objets épinglés de cette tentative restent en place, le retrait natif ayant refusé de certifier la disparition du cgroup. Les [contrôles de C04](pilot/direct/inspect04/README.md) et la variante C05 n’interviennent sur aucun objet Cilium.

**Adaptive88E.** [h10](results/advance/h10.csv), dépassements sur les intervalles mesurés. High 0/98 (max 3,650 s), Medium 0/68 (max 4,686 s), Low 0/56 (max 5,886 s). Lectures source sur 72 s, 210. Les pics sur la trace complète sont de 180 en 60 s et de 215 en 72 s.

**[Adaptive88E, six blocs](results/advance/README.md).** 72/72 retraits détectés en dix secondes. Sur Low, 135/280 dépassements précédemment et 0/296 avec E. Les pics de lectures respectent les deux fenêtres. La détection Medium de h07 se dégrade malgré le respect de τ.

**[Comparaison HG/E/F](results/fair/README.md).** F améliore Medium sur h07 sans retrouver le délai HG. Sur h09, F est plus lent que E. Les 24 retraits sont détectés en dix secondes, sans dépassement de τ sur les 308 intervalles. Les deux plafonds glissants sont respectés.

**[Fast05 sur AKS](results/fast05/README.md)**. Après ajout de la lecture des générations observées, le canal passe de pending à applied sans remplacement. Un seul PUT après reprise. Le contrôle strict du redémarrage reste inconclusif.

**[C05 intégré sur AKS](results/integrated05/README.md)**. Mise à jour du noyau à 438,027–438,046 ms. Premières pertes antérieures à la mise à jour et 12 expirations avant la décision. Les 1 280 opérations témoins ont réussi. L’attribution exclusive et la continuité restent inconclusives.

**[Reprise TCP avec coopération applicative](results/cooperate/README.md)**. Les deux nœuds ont conservé leurs sockets. Reprise dans les 130 ms pour 53/53 opérations entrantes et 53/53 sortantes. Les refus avant écriture ne sont pas des rejets de paquets. La perte d’autorisation explicite observée lors de Fresh‑3 est conservée séparément.

**[Inventaire avant Pending](pilot/direct/inspect_pair/README.md).** Sur le même démarrage AKS, les dix entrées des deux anciens répertoires sont encore présentes. La lecture en double confirme leurs métadonnées. Le nettoyage reste non certifié. La [qualification HTTP](neuvector/live/README.md) n’a pas donné de comparaison recevable. Une rupture de collecte, une autorisation remplacée trop tôt, un départ tardif et une incertitude entre horloges ont été constatés. Aucun bras isolé ne compte comme paire.

**[C06 · renouvellements sur le premier nœud](results/renewal/README.md)**. Après ajout de la relecture anticipée, 21 des 176 opérations cible avant retrait dépassent le délai, contre 12/180 dans C05. L’agent signe un refus `decision_unavailable`. Les deux épisodes `Pending` signés précèdent les sondes. Le témoin réussit 1 280/1 280 opérations. L’objectif de disponibilité échoue, l’effet propre de la relecture reste indéterminé. Les deux archives sont vérifiées sur les deux comptes.

**[C07 · arrêt avant mesure sur le second nœud](pilot/recover07/README.md)**. Le sélecteur de nœud change l’identité signée du modèle. La génération 197 reste révoquée. Le [reçu final](pilot/recover07/restore07.json) atteste les sept placements rétablis, la cible à zéro et l’absence d’agent C07. Le script a vérifié la disparition du webhook de validation temporaire et des vingt objets RBAC du pilote avant d’émettre le reçu. Les pièces de démarrage, le relevé préalable et le reçu final ont été relus sur les deux comptes. Aucun résultat de trafic C07. La [variante de relecture après refus](pilot/renewal2/README.md) est validée hors cluster seulement.

**[eBPF seul · verdict FAIL](results/actuator/EBPF_FR.md)**. Les deux copies relues donnent 5 succès distants sur 234 tentatives après décision, puis 0 livraison sur 229 après activation. La boucle locale de la cible échoue aussi. Le témoin distant réussit 320/320. Ce bras HTTP ne fait partie ni des 88 expériences ni des huit paires NeuVector. Il ne valide pas à lui seul un contraste causal.

**[Contraste eBPF et témoin sans filtre](results/actuator/CONTRASTE_FR.md)**. Une paire inter-nœuds vérifiée sur les deux archives par bras. Pendant les 60 s de retrait, 11/240 succès distants avec eBPF, 240/240 sans filtre. Les deux flux du témoin non ciblé restent disponibles. La sonde locale de la cible échoue sous eBPF. Le bras combiné est exclu de l’estimation pour décalage d’horloge hors seuil.

**31 décembre · [Qualification HTTP04](results/nvhttp/QUALIFICATION_01_FR.md)** — TRG et NeuVector ont tous deux perturbé la boucle locale de la cible. Les deux verdicts FAIL restent hors des huit paires nominales. Les deux témoins sont restés joignables. Le [CSV](results/nvhttp/qualification-01.csv) sépare les fenêtres de mesure et les périmètres CPU.

**[HTTP05 · qualification AKS de la santé locale](pilot/selective/AKS_FR.md)** — Sur 2/2 nœuds, le contrôle d’écho autorisé réussit. La connexion locale sans permission, celle d’un autre port et la session après expiration sont refusées sur les deux nœuds. La comparaison HTTP reste indépendante de cette vérification locale.

**[C08, renouvellements sur le premier nœud](results/renewal2/README.md)** — 176/176 opérations légitimes avant la décision. Quatre succès de transition après décision et avant activation, aucun sur 1 096 créneaux après activation, dont 56 sur socket déjà fermée. Témoin 1 280/1 280. Les deux erreurs de lecture précèdent le trafic. Le gain sous incident et l’attribution exclusive au noyau restent indéterminés. Validation complémentaire distincte des 88.

**[Attente avant la commande NeuVector](results/nvdelay/README.md)** — Sur la seule qualification HTTP04, 2,050 des 3,351 s avant intention de commande correspondent aux deux vérifications de la cible. La réponse au PATCH suit 132 ms plus tard. Ce délai ne donne pas la latence du filtrage. L’édition HTTP05 utilise des journaux séparés. Aucune qualification ne compte dans ses huit paires.

**[Renewal2 sous trafic, nœud B](pilot/renewal120/published/B/overview.csv)** — 192 s, 6 144 créneaux, 31 renouvellements signés dans la fenêtre avant retrait. [54 échecs sur 1 968 opérations cible](pilot/renewal120/published/B/streams.csv), [40 épisodes](pilot/renewal120/published/B/interruptions.csv), tous suivis de reprise. Six générations Pending et quatre lectures indisponibles. L’objectif de continuité échoue. Quatre réponses après décision précèdent l’activation à 940,354–940,364 ms. Aucun succès sur 1 088 créneaux cible après activation. Témoin 3 072/3 072 sur tout l’essai. Première perte avant activation, attribution exclusive indéterminée. La sonde commence 127,09 s après le premier octroi signé. L’amorce refusée avant trafic est conservée. Ce pilote ne prolonge ni C08 ni les 88 expériences.

**C09, décomposition des interruptions [sur le nœud B](pilot/renewal120/causes/README.md).** 52 des 54 opérations hors délai ont démarré pendant dix fermetures communes. Deux ont démarré après la réouverture sur la même connexion persistante. Aucun bail expiré avant retrait. Les réponses tardives ne prouvent pas la cause du retard. Les six modèles techniques sont rétablis à l’arrêt après sauvegarde. L’inventaire confirme le retrait des droits du pilote. Le détachement des six objets épinglés reste à vérifier.

**[HTTP05, eBPF seul](results/qualif05/EBPF_FR.md)**. Sur le bras inter-nœuds, 0/245 succès distants entre activations, santé 245/245 et 0/61 connexions depuis le port local non autorisé. L’attribution individuelle reste indéterminée. Le résultat de qualification reste hors des paires nominales.

**[C10, avant correction du renouvellement](pilot/renewal120/COMPARAISON_FR.md)**. Sur A, 52/1 988 opérations légitimes hors délai, 0/1 068 succès après activation, 3 072/3 072 succès témoins. Activation à 913,91 ms. La disponibilité reste en échec sur A et B. Le délai jusqu’au refus stable commun dépasse une seconde sur les deux nœuds. Nouvelle version à évaluer séparément.

**[HTTP05 sans filtre](results/qualif05/SANS_FR.md)**. Sur les quatre flux, 320/320 succès par flux. Les 80 connexions locales de contrôle réussissent. Une tentative technique exclue pour décalage d’horloge est conservée. [Renewal3](pilot/renewal3/README.md) a été compilé pour les deux nœuds. Les quatre digests sont [consignés](pilot/renewal3/ACR.json). L’efficacité du correctif reste à mesurer.

**[Isolement Blue-Green](pilot/bg/verification1158/review.json)**. Le 31 décembre à 11 h 58 min 56 s UTC, les deux nœuds sont prêts et aucun ne satisfait le placement jetable prévu. Le diagnostic réseau antérieur reste distinct de cette lecture. L’isolement de l’identité cloud, du trafic hôte et des sorties n’est pas attesté. Les deux pilotes historiques restent NOT_RUN. Le [retrait des épingles C10](pilot/pinreview/RETRAIT_C10_FR.md) a refusé la lecture du cgroup, sans preuve de détachement. Le retrait des permissions du pilote est vérifié.

## 31 décembre • Première comparaison de Renewal3 sur AKS

| Série | Exécuté et contrôlé | Reste | Limite principale |
|---|---:|---:|---|
| Renewal3 | C11 sur A | C12 sur B | Deux sessions persistantes fermées avant le retour de l’autorisation |
| HTTP05 H5-Pool | 0 paire nominale | 8 paires | Les qualifications restent séparées |
| Blue-Green | 0 pilote | 2 pilotes | [Isolement non démontré](pilot/bg/verification1158/review.json) |

[Comparaison C10 et C11](pilot/renewal3/compare/partial-A/COMPARAISON.md) et [durée des lectures](pilot/renewal3/compare/LATENCE.md). Après réouverture, les 31 renouvellements de C11 ont été confirmés. Sur la fenêtre commune de 120 s, les échecs en connexion neuve passent de 24/960 à 0/960 et ceux des sessions persistantes de 24/960 à 960/960. Les témoins réussissent 3 456/3 456 opérations. La coupure intermédiaire n’existait pas dans C10. Ce contraste ne permet donc pas d’isoler l’effet causal du code. L’activation finale est mesurée à 715,455 ms. Le refus stable des quatre flux reste indéterminé. Les 88 essais historiques restent inchangés.

## 31 décembre • Correction de la sonde de reprise TCP

[Résultats et vérification](pilot/recovery/README.md) · [CSV des quatre contrôles](pilot/recovery/results/idle11.csv)

Le test de reprise en boucle locale a été exécuté dans quatre Pods AKS, avec une seule version active à la fois. Après 44 créneaux silencieux, 0/40 échanges reprennent sur chaque nœud avec l’ancienne sonde et 40/40 avec la correction. Les témoins continus répondent sur 416/416 créneaux. Ce résultat porte sur la gestion du délai d’inactivité par la sonde. L’activation eBPF et la réautorisation intégrée ne sont pas mesurées par ce contrôle. C11 reste défavorable. La première tentative C12 n’a distribué aucun plan de trafic et reste exclue de la comparaison.

## 31 décembre • Vérification du périmètre Blue-Green

[Décision de 14 h 19 UTC et pièces de contrôle](pilot/bg/verification1419/README.md). Deux nœuds prêts, zéro éligible sur deux, restriction des métadonnées non attestée. Les deux pilotes restent NOT_RUN. Aucun contrôleur ingress-nginx historique n'a été déployé. Ce statut ne fournit aucune mesure de continuité du trafic.

## 31 décembre • Renewal3 sur les deux nœuds, sonde initiale

[Résultats C09, C10, C11 et C13](pilot/retry12/paired/COMPARAISON.md) · [Détail des renouvellements](pilot/retry12/paired/renewals.csv) · [Latences des lectures](pilot/retry12/paired/latency.csv) · [Incident C12](pilot/live120/ABORT12.md)

| Mesure | C11 sur A | C13 sur B |
|---|---:|---:|
| Renouvellements distincts confirmés | 31/31 | 31/31 |
| Succès neufs sur 120 s comparables | 960/960 | 960/960 |
| Succès persistants sur les mêmes créneaux | 0/960 | 0/960 |
| Témoins de la capture complète | 3 456/3 456 | 3 456/3 456 |
| Décision → activation du retrait final | 715,455 à 715,473 ms environ | 696,929 à 696,944 ms |
| Refus stable sur les quatre flux | Indéterminé | Indéterminé |

Les six identifiants d’image du runtime, pour le client, la cible et le témoin sur chaque nœud, portent le digest `sha256:400c0a1f56cc27a98dad2d3c707a4c48b20d9f74b4618dfa7fda0d1885eabcd1`. Les deux sessions persistantes de chaque essai sont déjà fermées après environ quatre secondes de silence. **Les deux échecs de continuité restent acquis.** Sur chaque nœud, le refus apparent après activation comprend 544 créneaux persistants sans émission. L’absence de réussite sur ces créneaux ne prouve aucun filtrage. La [sonde corrigée](pilot/recovery/README.md) requiert des autorisations distinctes.

Aucun épisode Pending, lecture indisponible ou expiration pendant les 31 renouvellements de chaque essai. Les relectures bornées ont duré au maximum 210,039 ms sur A et 124,445 ms sur B. Les 95 observations sans nouvelle fenêtre sur les 127 de chaque essai ne sont pas des mesures supplémentaires de latence. La résistance du décalage de 650 ms à une latence supérieure reste inconnue.

## C14 sur le nœud A · 31 décembre

[Comparaison à C11](pilot/idle32/paired/A/LECTURE.md) et [détail par flux](pilot/idle32/paired/A/timings.csv). Les trois conteneurs applicatifs exécutent le digest idle01. Les 31 renouvellements attendus sont observés. Dans les 120 s suivant l’activation du rétablissement, les échecs persistants passent de 960/960 à 0/960. Les quatre flux témoins ont réussi 3 456/3 456 opérations sur la fenêtre entière. Cependant, le critère de continuité **depuis la décision** échoue avec 10 échecs sur 2 000, dont quatre sur flux persistants. Le verdict intégré reste indéterminé.

**Les deux directions TCP montrent une livraison différée.** Sur 104 écritures persistantes émises strictement pendant le premier retrait, aucune n’est reçue pendant le blocage et 104 le sont après réouverture, 52 dans chaque direction. Le [compte historique](pilot/idle32/paired/inputs-A/recovery.csv) de 96 est limité aux opérations terminées avant la décision de rétablissement. Les références temporelles diffèrent. L’écho ne mesure pas l’exécution d’une action métier. Un récepteur doit vérifier la fraîcheur de l’opération et son autorisation avant de l’exécuter. Le [test de génération distinct](results/livegen/README.md) ne constitue pas un test de ce contrôle dans C14.

Le dernier retrait s’active entre 690,745 et 690,760 ms après décision. La série stable commence à 911,597 ms, la première expiration est observée à 1 091,315 ms et la série est confirmée à 2 093,530 ms. Quatre requêtes réussissent après la décision, aucune après l’activation. Les 46 créneaux déjà fermés parmi les 544 créneaux persistants postérieurs ne prouvent aucun filtrage. Pas de conclusion sur la contribution isolée de l’agent en présence des autres politiques.

## HTTP05 et H5-Pool · paire 01

[Résultats et dénominateurs](results/nominal05r/BILAN_H5R_01_FR.md) · [Détail des délais](results/nominal05r/h5r-01-delays.csv).

Retrait inter-nœuds, TRG puis NeuVector. Deux bras vérifiés et recevables. Après la décision, la cible répond à 2/236 requêtes pour TRG et 8/236 pour NeuVector. Les deux témoins réussissent 640/640 requêtes par bras. La sonde locale de la cible réussit 320/320 pour TRG et 75/320 pour NeuVector. Le retour des deux services est observé. La perte de sélectivité reste un échec au regard du test. La politique de quarantaine NeuVector a sa propre sémantique. L’attribution individuelle des pertes réseau est indéterminée.

Avec H5-Pool, les deux vérifications de cible qui précèdent la commande NeuVector totalisent 482,175 ms. L’intention d’isoler arrive à 1,775 s de la décision, contre 3,351 s dans la [qualification HTTP04](results/nvdelay/README.md). C’est une observation descriptive. La qualification emploie d’autres images et ne compte pas dans les huit paires. Le coût du proxy de gestion n’est pas instrumenté. Les périmètres processeur et mémoire des agents diffèrent.

## C15 sur le nœud B · 31 décembre

[Comparaison à C13](pilot/idle32/paired/B/LECTURE.md) et [détail par flux](pilot/idle32/paired/B/timings.csv). Les trois conteneurs applicatifs exécutent le digest idle01. En 120 s après réactivation, les échecs persistants passent de 960/960 à 6/960 et les échecs sur connexions neuves de 0/960 à 4/960. Les témoins réussissent 3 456/3 456 opérations. Depuis la décision de rétablissement, le critère de continuité échoue avec 22 échecs sur 2 016. Le verdict intégré reste indéterminé. Les 31 renouvellements sont confirmés. Un état indisponible est enregistré parmi les 127 observations de renouvellement, sans Pending ni expiration. L’agent a refusé un état incohérent à la transition des générations 62 et 63. Une lacune dépasse 1,5 s.

Le retrait final s’active entre 723,768 et 723,778 ms après décision. Deux succès surviennent après décision, aucun après activation. La séquence commune débute à 939,644 ms et sa confirmation intervient à 2 120,307 ms. Sur les 544 créneaux persistants postérieurs au retrait final, 47 sont déjà fermés. Une fermeture ne démontre aucun rejet du noyau.

**Les deux sens de trafic présentent des réceptions différées sur chaque hôte.** Les [104 écritures sur A](pilot/idle32/paired/delivery-A/joins.csv) et les [96 sur B](pilot/idle32/paired/delivery-B/joins.csv) sous retrait temporaire sont reçues après la réouverture. Sur A, deux échos ont même respecté les 180 ms du client. L’effet applicatif reste inconnu. Les contrôles [fresh-1](results/fresh/README.md) et [de génération](results/livegen/README.md) ont utilisé d’autres formats de messages. Ils ne valident pas cette propriété dans idle01.

## Paire 02 mixte conservée hors compteur

[Rejeu et conditions](neuvector/http05/retry/second/README.md) · [Observations](results/nominal05x/h5x-02.csv) · [Phases et coûts](results/nominal05x/h5x-02-delays.csv).

Le bras initial NeuVector a été conservé. La première tentative TRG a dépassé la borne de décalage entre horloges. La nouvelle tentative TRG passe les mêmes contrôles temporels. Elle possède un identifiant de journal distinct, intégré aux binaires. Leurs empreintes diffèrent donc entre les deux bras. Cette paire intra-nœud documente les observations individuelles. Elle est exclue des différences appariées à images identiques.

| Bras | Réponses cible après décision | Réponses de santé pendant le retrait | Début stable depuis la décision | Retour confirmé depuis la levée |
|---|---:|---:|---:|---:|
| NeuVector H5 | 8/237 | 11/240 | 2 228,883–2 248,883 ms | 7 431,643–7 451,643 ms |
| TRG 3.2 H5R | 2/237 | 240/240 | 907,801–927,801 ms | 1 903,411–1 923,411 ms |

La reprise nécessaire à l’homogénéité emploiera deux identifiants distincts dans l’ordre prévu, NeuVector en premier. Les mesures de ce tableau restent inchangées quel que soit le résultat du bloc homogène.

## HTTP05 sur deux nœuds, paire 03

[Les deux bras](results/nominal05/h5-03.csv) retrouvent le service et conservent leurs 640/640 réponses témoins. Après la décision signée, la cible répond encore à 2/236 requêtes pour TRG et 10/238 pour NeuVector. La sonde de santé locale fonctionne dans 320/320 et 78/320 créneaux respectivement. L’échec de sélectivité reste dans le [bilan apparié](results/nominal05/BILAN_H5_03_FR.md). Les six autres rangs restent à vérifier à images identiques dans chaque paire.

## C16 sur le nœud A

[Lecture des opérations](pilot/mixed16/app/C16/README.md) et [comparaison avec C14](pilot/mixed16/paired/A/LECTURE.md). Les 96 écritures entièrement sous retrait reçues après rétablissement n'ont donné lieu à aucun incrément. L'échec de reprise persiste pour quatre requêtes légitimes sur 1 920. Elles avaient déjà expiré lors de la lecture par le serveur. Les 3 456 créneaux témoins réussissent. La continuité reste en échec et le verdict intégré indéterminé.

## HTTP05 sur un nœud, paire 02 homogène

[Les deux bras H5M](results/nominal05m/h5m-02.csv) utilisent les mêmes images. Sur les 238 requêtes lancées après décision dans chaque bras, 3 réussissent encore avec TRG et 9 avec NeuVector. La santé locale donne 320/320 et 72/320 réponses. Les deux témoins ont répondu dans chaque bras et le service distant s’est rétabli. L’échec de sélectivité reste dans [la synthèse](results/h5pairs/SYNTHESE_FR.md). Les observations mixtes H5X restent séparées.

## C17 sur le nœud B et comparaison Fresh16

[Les deux nœuds](pilot/mixed16/README.md) conservent leurs connexions persistantes lors du retrait temporaire et confirment 31 renouvellements chacun. Les 3 832 opérations éligibles à la lecture ont été exécutées sur 3 840 prévues. Les huit expirations d’opérations restent des interruptions de service. Les 6 912 créneaux témoins réussissent. Aucune indisponibilité de renouvellement n’a été observée sur B cette fois. Une seule réalisation ne démontre pas la disparition de l’incident de C15.

## Paire témoin 04, même nœud

[Les deux bras sans retrait](results/nominal05/BILAN_H5_04_FR.md) ont servi 240/240 requêtes sur la cible pendant la fenêtre de 60 s. Chaque contrôle de santé et chaque flux témoin atteint 320/320 réponses par bras sur 80 s. Les délais de révocation et de retour sont inapplicables sur ce rang.

## C18 sur B, relecture après refus

[Les deux copies et les incréments serveur](pilot/mixed16/resume18/audit/C18/README.md) confirment 80/80 opérations différées rejetées. Les 11 expirations légitimes sur 1 920 opérations prévues, contre 4 dans C17, restent des interruptions. Aucun conflit de lecture éligible n’a déclenché la variante. Son efficacité reste indéterminée.

## Paire 05, inter-nœuds

[Rejeu des deux bras HTTP05](results/nominal05/BILAN_H5_05_FR.md). Sur 238 départs après décision par bras, 3 réponses aboutissent avec TRG et 9 avec NeuVector. La santé locale réussit 320/320 contre 77/320. Les deux contrôles non ciblés réussissent chacun 320/320 dans chaque bras. Les deux rétablissements sont observés. La perte de santé de la cible reste un échec au critère de sélectivité.

## Paire 06, témoin inter-nœuds

[Les deux bras](results/nominal05/BILAN_H5_06_FR.md) ont servi 240/240 requêtes sur la fenêtre centrale. La santé de la cible et les deux sondes témoins ont chacune répondu 320/320 dans chaque bras. Les deux contrôles sans retrait sont complets. Aucun délai d'isolation n'est défini dans ces contrôles.

## Paire 07, intra-nœud

[Résultat vérifié](results/nominal05/BILAN_H5_07_FR.md). Les départs certainement postérieurs à la décision donnent 2/237 succès avec TRG et 10/238 avec NeuVector. La santé locale de la cible réussit 320/320 avec TRG, 80/320 avec NeuVector. Les deux sondes témoins ne perdent aucune réponse. La quarantaine de NeuVector perd la sélectivité attendue. Les deux bras récupèrent.

## C19 · reprise sur A

[Rejeu de C19, comparaison avec C16 et coûts](pilot/recover19/audit/C19/README.md). Les 88 opérations différées n’ont produit aucune exécution. Le contrôle distinct sur les deux sens a refusé la génération précédente encore valide et exécuté la génération courante. Sur les créneaux suivant l’activation pendant 120 s, on passe de 1 916/1 920 à 1 920/1 920. La continuité stricte reste en échec depuis la décision. Le contrôle du retrait des objets épinglés reste incomplet après disparition du chemin du cgroup. L’inventaire a été conservé sans détachement forcé.

## C20 · reprise sur B

[Comparaisons C20, C17 et C18](pilot/recover19/audit/C20/README.md). Les captures de C19 et C20 ont été relues chacune sur deux comptes. Les 3 840 opérations cibles ont toutes respecté l’échéance pendant les 120 s suivant l’activation de la réautorisation. Les 192 différés reçus après retrait ont été refusés, dont deux avant 180 ms sur B. Les 4 défis d’ancienne génération toujours valide ont été rejetés et les 4 opérations courantes exécutées. Le verdict de continuité depuis la décision reste défavorable sur les deux nœuds. Ces deux mesures de validation ne changent aucun effectif des campagnes antérieures.

## Paire 08 et clôture des comparaisons HTTP05

Les [huit paires](results/h5pairs/SYNTHESE_FR.md) ont passé le rejeu privé puis public, hors des 88 expériences. Le [rang 08](results/nominal05r/BILAN_H5R_08_FR.md) a mesuré NeuVector puis TRG32. Le premier a laissé passer 10/238 requêtes après décision et maintenu 74/320 réponses locales de santé. Le second a laissé passer 1/236 requêtes et maintenu 320/320 réponses de santé. Les deux ont retrouvé cinq réponses distantes consécutives. Les [incidents de lecture](neuvector/http05/retry/rescue8/README.md) restent exclus et archivés.

Le [CSV des différences appariées](results/h5pairs/paired.csv) distingue conditions, placements et éditions. Une seconde lecture des deux copies des 16 captures a confirmé les effectifs par flux et par fenêtre sur 20 480 créneaux. L’attribution individuelle des pertes HTTP reste indéterminée.

**31 décembre, 19 h 11 UTC.** Deux lectures bpffs indépendantes par nœud, en lecture seule. Les deux Pods de lecture ont été retirés. Vérification des correspondances entre les deux fournisseurs Kubernetes et les deux instances Azure du pool système. Les images du [correctif TCP](pilot/reauth21/REAUTH21.md) et de [la variante Adaptive88G](adaptive/hg07/README.md) sont épinglées. Ni le redémarrage ni la disponibilité des images ne valent validation des corrections.
