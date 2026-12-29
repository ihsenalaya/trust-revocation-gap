"""Génération locale des modèles Grafana et Prometheus. Aucune connexion."""
import json
from pathlib import Path
import string

UID = "trg31-bg-prom"
DS = dict(type="prometheus", uid=UID)
SYS = "trg31-bg-system"
CA = "/etc/prometheus/trust/"
TOKEN = "/var/run/secrets/kubernetes.io/serviceaccount/token"
CAD = 'job="trg31-bg-cadvisor",container!="",container!="POD"'
KEY = 'instance,namespace,pod,container'
VJOB = 'job="trg31-bg-export"'
AGE = 'time() - node_textfile_mtime_seconds{job="trg31-bg-export",file=~"(.*/)?trg31-(local|cluster)[.]prom"}'
CPU = f'sum by ({KEY}) (rate(container_cpu_usage_seconds_total{{{CAD}}}[1m]))'
QUOTA = f'max by ({KEY}) (container_spec_cpu_quota{{{CAD}}} > 0) / max by ({KEY}) (container_spec_cpu_period{{{CAD}}} > 0)'
MEMORY = f'max by ({KEY}) (container_memory_working_set_bytes{{{CAD}}})'
MEMLIMIT = f'max by ({KEY}) (container_spec_memory_limit_bytes{{{CAD}}} > 0)'
CPU_UTIL = f'({CPU}) / ({QUOTA})'
MEM_UTIL = f'({MEMORY}) / ({MEMLIMIT})'
SCRAPE = 'up{job=~"trg31-bg-.*"}'
SIZES = "trg31_agent_bound_pods", "trg31_agent_allowed_pods"


def dashboard():
    panels = []
    top = 0

    def add(panel):
        panel["id"] = len(panels)+1
        panels.append(panel)

    def row(title):
        nonlocal top
        add(dict(type="row", title=title, collapsed=False, panels=[],
                 gridPos=dict(x=0, y=top, w=24, h=1)))
        top += 1

    def band(*widgets):
        nonlocal top
        width = 24 // len(widgets)
        for i, (title, unit, queries, note) in enumerate(widgets):
            targets = [dict(datasource=DS, refId=letter, expr=q, legendFormat=legend, range=True)
                       for letter, (q, legend) in zip(string.ascii_uppercase, queries)]
            stat = unit == "stat"
            opts = (dict(reduceOptions=dict(calcs=["lastNotNull"], fields="", values=False),
                         graphMode="none", textMode="value_and_name", colorMode="none")
                    if stat else dict(legend=dict(displayMode="list",placement="bottom",showLegend=True),
                                      tooltip=dict(mode="multi", sort="desc")))
            if stat:
                for t in targets:
                    t.update(range=False, instant=True)
            defaults = dict(unit="short" if stat else unit, noValue="indisponible")
            add(dict(type="stat" if stat else "timeseries", title=title, description=note,
                     gridPos=dict(x=i*width, y=top, w=width, h=5 if stat else 8),
                     datasource=DS, targets=targets, options=opts,
                     fieldConfig=dict(defaults=defaults, overrides=[])))
        top += 5 if stat else 8


    row("Collecte et fraîcheur · contrôle préalable")
    band(("Scrape disponible", "stat", [(SCRAPE,"{{job}} · {{instance}}")],
          "Contrôler aussi les cibles attendues. Une cible disparue peut ne plus être affichée."),
         ("Agent en activité", "stat", [("trg31_agent_up", "{{nodename}}")],
          "Indique le dernier cycle complet. Aucune preuve d’application par paquet."),
         ("Watch de l’ancre", "stat", [("trg31_bg_watch_up", "{{nodename}}")],
          "Flux établi. Un watch connecté ne garantit pas la fraîcheur de chaque événement."))

    row("Agent Blue · en direct après un futur déploiement")
    band(("Pods par phase", "short",
          [("sum by (phase) (trg31_bg_pods)","{{phase}}")],
          "Initial inclut la garde au démarrage. En R, la phase est hypothétique."),
         ("Bail avant retrait", "s",
          [("trg31_agent_lease_seconds and (trg31_agent_allowed_pods > 0)","{{nodename}}")],
          "Autorisation générale. La fenêtre sélective a sa propre échéance."),
         ("Dernière activation locale", "s",
          [("trg31_bg_channel_to_activation_seconds","{{nodename}}")],
          "T2 haut moins T1 au dernier retrait mesuré. Aucun délai inter-nœuds ici."))
    band(("Paquets du webhook", "pps",
          [('sum by (direction,outcome) (rate(trg31_bg_packets_total{path="webhook"}[1m]))',
            "{{direction}} · {{outcome}}")],
          "Sur Blue, port local 8443. would_drop est une simulation en R."),
         ("Rejets réels après retrait", "pps",
          [('sum by (path,phase) (rate(trg31_bg_packets_total{outcome="dropped",phase!="initial"}[1m]))',
            "{{path}} · {{phase}}")],
          "Rejets effectifs de la garde E, toutes directions."),
         ("Trafic applicatif pendant le drainage", "pps",
          [('sum by (path,outcome) (rate(trg31_bg_packets_total{path=~"proxy|backend",phase="selective"}[1m]))',
            "{{path}} · {{outcome}}")],
          "Débit de paquets. Les réponses HTTPS complètes exigent un témoin indépendant."))
    band(("Observations par seconde", "ops",
          [("sum by (result) (rate(trg31_agent_events_total[1m]))","{{result}}")],
          "Les observations de refus et d’erreur peuvent se recouvrir."),
         ("Pods restant dans le cycle", "short",[("trg31_agent_queue_depth", "{{nodename}}")],
          "La file de l’agent ne mesure pas la file du contrôleur."))

    row("Futur export Kubernetes · fichiers du dernier essai traité")
    band(("Écritures d’ancre", "stat",
          [("trg31_bg_file_commits","{{arm}} · {{side}} · {{result}}")],
          "Nombre d’événements de validation reçus. Une écriture n’atteste aucun rejet."),
         ("Décisions d’admission", "stat",
          [("trg31_bg_file_admissions","{{arm}} · {{result}}")],
          "Les requêtes absentes ou mal formées ne peuvent être déduites de ce fichier."),
         ("Rapprochement des Pods Blue", "stat",
          [("trg31_bg_file_blue_pods","{{arm}} · observés"),
           ("trg31_bg_file_matching_pods","{{arm}} · {{action}} · rapprochés")],
          "Le dénominateur est l’ensemble des UID observés et non l’inventaire réel."))
    band(("Largeur de l’intervalle T0", "s",
          [("trg31_bg_file_commit_width_seconds","{{arm}} · {{action}}")],
          "Appel d’écriture vu du contrôleur. Aucune soustraction de deux horloges de nœuds différents."),
         ("Pire délai local T1 → T2", "s",
          [("trg31_bg_file_agent_delay_seconds","{{arm}} · {{action}} · {{bound}}")],
          "Maxima distincts des bornes parmi les Pods rapprochés. Ce délai ne mesure pas T0 → T4."),
         ("Âge des fichiers", "s",[(AGE,"{{file}}")],
          "Temps depuis la publication du fichier. Aucune indication de l’âge réel du retrait."))

    row("Banc local HTTPS · export facultatif, hors Kubernetes")
    band(("Verdict du vérificateur de trafic", "stat",
          [("trg31_bg_loop_verdict","{{mode}} · {{verdict}}")],
          "Le mode fault est un contrôle négatif intentionnel."),
         ("Contrôle local complémentaire", "stat",
          [("trg31_bg_loop_strict_ok","{{mode}}")],
          "1 uniquement si le contrôle local est conforme. Indépendant du verdict gelé."),
         ("Interruption maximale", "s",[("trg31_bg_loop_max_gap_seconds","{{mode}}")],
          "Plus grand écart entre les succès principaux, bords de fenêtre compris."))
    band(("Requêtes prévues", "stat", [('trg31_bg_loop_requests{client=~"main|witness"}',"{{mode}} · {{client}}")],
          "main regroupe nouvelles connexions et connexions réutilisées."),
         ("Requêtes en défaut", "stat",[('trg31_bg_loop_failures{client=~"main|witness"}',"{{mode}} · {{client}}")],
          "Le mode fault conserve la requête volontairement en échec."),
         ("Latence des succès", "s",
          [('trg31_bg_loop_latency_seconds{client="main"}',"{{mode}} · {{stat}}")],
          "Depuis l’instant planifié. Percentiles empiriques et maximum des requêtes principales réussies."))
    band(("Disponibilité du trafic principal", "percentunit",
          [('1 - trg31_bg_loop_failures{client="main"} / (trg31_bg_loop_requests{client="main"} > 0)', "{{mode}}")],
          "Proportion de succès parmi les appels programmés. Hors sondes témoins et flux longs."),
         ("Durée de la condition", "s", [("trg31_bg_loop_duration_seconds","{{mode}}")],
          "Contrôle local uniquement. Les durées diffèrent selon le scénario."))
    band(("CPU local par processus", "s",
          [("trg31_bg_loop_cpu_seconds","{{mode}} · {{process}}")],
          "Secondes CPU de toute la condition locale. Les durées de contrôle peuvent différer."),
         ("Pic résident local", "bytes",
          [("trg31_bg_loop_peak_rss_bytes","{{mode}} · {{process}}")],
          "Pic individuel, sans simultanéité supposée."))

    row("Consommation Kubernetes · cible cAdvisor facultative")
    leg = "{{namespace}} / {{pod}} · {{container}}"
    note = "Une limite absente ou non positive supprime le ratio. Ne pas interpréter une série absente comme zéro."
    band(("CPU consommé", "cores", [(CPU, leg)], "Secondes CPU par seconde sur une minute."),
         ("Quota CPU", "cores", [(QUOTA, leg)], "Rapport quota sur période. "+note),
         ("CPU sur quota", "percentunit", [(CPU_UTIL,leg)], note))
    band(("Mémoire active", "bytes", [(MEMORY,leg)], "Working set observé par conteneur."),
         ("Plafond mémoire", "bytes", [(MEMLIMIT,leg)], "Vérifier la représentation des valeurs illimitées."),
         ("Mémoire sur plafond", "percentunit", [(MEM_UTIL,leg)], note))
    band(*[(title, "Bps", [('sum by (namespace,pod) (rate(container_network_'+k+'_bytes_total{job="trg31-bg-cadvisor",pod!=""}[1m]))',
                             "{{namespace}} / {{pod}}")],
             "Trafic du Pod, interfaces agrégées. Aucun lien individuel avec les rejets.")
           for k,title in (("receive","Débit reçu"),("transmit","Débit émis"))])
    return dict(uid="trg31-bg", title="TRG Blue-Green · Protection et continuité", tags=["TRG","3.1"],
                schemaVersion=39,version=1,editable=False,timezone="utc",refresh="10s",
                time=dict(**{"from":"now-30m","to":"now"}),panels=panels)

def pod_job(name, port):
    def meta(key):
        return "__meta_kubernetes_pod_"+key
    def keep(key, pattern):
        return dict(action="keep", source_labels=[meta(key)], regex=pattern)
    config = dict(job_name="trg31-bg-"+name,
                  kubernetes_sd_configs=[dict(role="pod", namespaces=dict(names=[SYS]))],
                  sample_limit=5000, target_limit=32,
                  relabel_configs=[keep("phase","Running"), keep("label_app",name),
                                   keep("container_init","false"), keep("ip","[0-9.]+"),
                                   dict(source_labels=[meta("ip")],target_label="__address__",
                                        regex="(.+)",replacement="${1}:"+str(port)),
                                   dict(source_labels=[meta("node_name")],target_label="nodename")],
                  metric_relabel_configs=[dict(source_labels=["__name__"],action="keep",regex="trg31_.*")])
    return config


def prometheus():
    jobs = [pod_job("agent",9090)]
    jobs.append(dict(job_name="trg31-bg-cadvisor", scheme="https",metrics_path="/metrics/cadvisor",
                     scrape_interval="15s", scrape_timeout="8s",sample_limit=10000,
                     authorization=dict(credentials_file=TOKEN),tls_config=dict(ca_file=CA+"kubelet-ca.crt"),
                     static_configs=[dict(targets=["worker-a.invalid:10250","worker-b.invalid:10250"])],
                     metric_relabel_configs=[
                         dict(source_labels=["namespace"],action="keep",regex="trg31-bg(-system)?"),
                         dict(source_labels=["__name__"],action="keep",
                              regex="container_(cpu_usage_seconds_total|memory_working_set_bytes|spec_cpu_(quota|period)|spec_memory_limit_bytes|network_(receive|transmit)_bytes_total)")]))
    jobs.append(dict(job_name="trg31-bg-export",scheme="https",scrape_interval="15s",sample_limit=512,
                     tls_config=dict(ca_file=CA+"textfile-ca.crt"),
                     static_configs=[dict(targets=["textfile.invalid:9100"])],
                     metric_relabel_configs=[
                         dict(source_labels=["__name__"],action="keep",
                              regex="trg31_bg_(loop|file)_.*|node_textfile_(mtime_seconds|scrape_error)")]))
    return {"global":dict(scrape_interval="5s",scrape_timeout="3s",evaluation_interval="5s"),
            "rule_files":["rules.yml"], "scrape_configs":jobs}


def rules():

    checks = [
        ("TargetDown", SCRAPE+" == 0","15s","critical","Cible de télémétrie injoignable."),
        ("NoAgent",'absent(up{job="trg31-bg-agent"})',"15s","critical","Aucun agent découvert."),
        ("AgentStalled","trg31_agent_up == 0","10s","critical","Cycle agent en défaut."),
        ("WatchLost","trg31_bg_watch_up == 0","5s","critical","Watch de l’ancre Blue perdu."),
        ("Error",'increase(trg31_agent_events_total{result="error"}[1m]) > 0',"0s","warning","Erreur locale à examiner."),
        ("LeaseShort","(trg31_agent_lease_seconds < 3) and (trg31_agent_allowed_pods > 0)","0s","warning","Bail général proche de son terme."),
        ("HookPass",'increase(trg31_bg_packets_total{path="webhook",phase!="initial",outcome="passed"}[30s]) > 0',"0s","critical","Paquet classé admis sur le listener après retrait."),
        ("IsolationPass",'increase(trg31_bg_packets_total{phase="isolated",outcome="passed"}[30s]) > 0',"0s","critical","Paquet classé admis pendant l’isolement."),
        ("CommitFailed",'trg31_bg_file_commits{result="failed"} > 0',"0s","critical","Écriture d’ancre échouée dans le dernier fichier."),
        ("IncompleteMatch","trg31_bg_file_matching_pods != ignoring(action) group_left trg31_bg_file_blue_pods","0s","warning","Certains Pods Blue du journal ne sont pas rapprochés."),
        ("LocalFailure",'trg31_bg_loop_verdict{verdict=~"failed|inconclusive"} == 1',"0s","warning","Échec ou preuve incomplète du banc local."),
        ("ExportStale","("+AGE+" > 3600) or ("+AGE+" < 0)","30s","warning","Date de fichier à vérifier."),
        ("TextfileError",'node_textfile_scrape_error{job="trg31-bg-export"} > 0',"0s","warning","Le collecteur de fichiers rencontre une erreur."),
        ("CpuPressure","("+CPU_UTIL+") > 0.9","2m","warning","CPU supérieur à 90 % du quota."),
        ("MemoryPressure","("+MEM_UTIL+") > 0.9","2m","warning","Mémoire active supérieure à 90 % du plafond."),
    ]
    rules = [dict(alert="TRG31BG"+name,expr=expr,labels=dict(severity=severity),
                  annotations=dict(summary=summary), **{"for":hold})
             for name,expr,hold,severity,summary in checks]
    return dict(groups=[dict(name="trg31-bg",interval="5s",rules=rules)])


def documents():
    source = dict(name="TRG Blue-Green",uid=UID,type="prometheus",access="proxy",
                  url="http://prometheus:9090",editable=False,isDefault=False,jsonData=dict(timeInterval="5s"))
    provider = dict(name="TRG Blue-Green",orgId=1,folder="TRG Blue-Green",type="file",disableDeletion=True,
                    allowUiUpdates=False,updateIntervalSeconds=30,options=dict(path="/var/lib/grafana/dashboards/trg31bg"))
    return {"grafana/provisioning/datasources/trg31bg.yaml":dict(apiVersion=1,datasources=[source]),
            "grafana/provisioning/dashboards/trg31bg.yaml":dict(apiVersion=1,providers=[provider]),
            "grafana/dashboards/trg31bg.json":dashboard(),
            "prometheus/prometheus.yml":prometheus(), "prometheus/rules.yml":rules()}


if __name__=="__main__":
    root = Path(__file__).resolve().parent
    for name,value in documents().items():
        target = root/name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(value,ensure_ascii=False,indent=2)+"\n", encoding="utf-8")
