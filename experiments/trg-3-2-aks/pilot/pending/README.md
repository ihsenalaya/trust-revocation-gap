# Lecture anticipée d’une génération en attente

Ce contrôle supplémentaire ne change pas la qualification du pilote C05. Lors du renouvellement g161, le canal observé était en attente entre les bornes du GET à +7,500–7,521 s, puis appliqué lors du GET à +8,000–8,013 s. La carte lue par l’agent refusait la génération à +7,567564 s et l’autorisait à +8,494932 s. Les deux reçus ont la même preuve et la même échéance. Le canal en attente et la condition ATA encore en retard sur le canal produisent tous deux le bit `Pending`. Les reçus ne distinguent pas ces deux chemins. Les compteurs de refus agrégés ne constituent pas une attribution de chaque paquet.

## Changement limité à l’agent

Après constat d’une génération strictement croissante, `TRUSTED`, `Pending=1`, `Grant=0`, l’agent doit d’abord avoir écrit et relu le refus et émis son reçu signé. Si la liste contenait exactement une cible, le cycle nominal peut ensuite effectuer **un seul** cycle intégral anticipé. Il attend 125 ms et exige un budget résiduel d’au moins 250 ms, vérifié avant et après l’attente. Le délai des requêtes est borné par la première échéance parmi le contexte parent, le bail existant et le prochain tic moins 25 ms. Ce budget limite les E/S interruptibles. Il ne garantit pas une durée réelle du cycle si une opération locale se bloque. La cadence nominale reste 1 s. La lecture supplémentaire ne se rappelle pas elle-même.

Aucune réponse antérieure n’est mise en cache pour autoriser un flux. Le cycle supplémentaire relit à nouveau la sélection, la filiation, le journal signé entourant les lectures ATA, canal et ancre, les liaisons et le processus. La signature, l’identité, la condition ATA exacte, la progression durable, la réserve d’horloge de 5 ms, la limite de 12 s et l’échéance du noyau restent celles de C05. Une expiration, une erreur ou une révocation suivent le traitement de fermeture d’origine. Un échec transitoire peut ainsi prolonger l’indisponibilité. Un cycle supplémentaire mené jusqu’au bout avec la même cible coûte une requête LIST et dix GET, plus les vérifications et le reçu local. Le code eBPF et le contrôleur restent identiques. La réduction du délai, la fréquence des coupures et les coûts restent à mesurer.

## Reproduction hors cluster

Depuis ce dossier, indiquer les sources AKS 3.1 dans `$AKS` et un chemin de destination neuf dans `$CTX`.

```sh
python3 -I -B pending.py build --aks-root "$AKS" --dest "$CTX"
```

L’empreinte du contenu complet, calculée comme dans `images/context.py`, doit passer de `adec3e1534f00636715172df6709955a299bff639fb94128d587b3721c0acf97` pour C05 à `4c96b862bf3088382170c8d32d466aff31db04d2e29cf5dfaa9d0531e491cd07` pour cette variante. Le Dockerfile d’origine conserve ses bases épinglées et exécute les tests avant de copier `/trg-agent` et `/trg31.o`. Utiliser une nouvelle référence d’image et enregistrer les empreintes effectives de sa compilation. Ne pas réutiliser les objets ni les preuves C05.

Sur Linux amd64 équipé de Go 1.27.5, Clang 15, cc, Python et du cache des dépendances Go, réserver **une copie jetable du contexte**, car la compilation y assemble son module. Les tests ne nécessitent ni montage de cgroup ni rattachement d’un programme au noyau.

```sh
export GOPROXY=off GOSUMDB=off CLANG=clang-15
cd "$COPIE"
bash compile.sh agent "$SORTIE_ABSOLUE_NEUVE"
cd agent32
CGO_ENABLED=0 GOWORK=off GOTOOLCHAIN=local go test -count=4 -mod=readonly -run '^TestPending32' .
```

Les tests ciblés couvrent le délai, le nombre de lectures, les cas où le cycle supplémentaire est omis, la borne d’expiration, les versions de journal discordantes, la signature altérée, le retard ATA et deux tentatives de réutilisation d’une génération antérieure encore fraîche. Le contrôle n’établit aucun effet sur AKS sans une acquisition distincte.
