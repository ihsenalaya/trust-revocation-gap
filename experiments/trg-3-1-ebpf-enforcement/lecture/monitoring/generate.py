"""Génération locale des modèles Grafana et Prometheus. Aucune connexion."""
import json
from pathlib import Path
import string

UID = "trg31-prom"
DS = dict(type="prometheus", uid=UID)
SYS = "trg31-system"
CA = "/etc/prometheus/trust/"
TOKEN = "/var/run/secrets/kubernetes.io/serviceaccount/token"
CAD = 'job="trg31-cadvisor",container!="",container!="POD"'
KEY = 'instance,namespace,pod,container'
VJOB = 'job="trg31-verifier"'
AGE = 'time() - node_textfile_mtime_seconds{job="trg31-verifier",file=~"(.*/)?verdict[.]prom"}'
CPU = f'sum by ({KEY}) (rate(container_cpu_usage_seconds_total{{{CAD}}}[1m]))'
QUOTA = f'max by ({KEY}) (container_spec_cpu_quota{{{CAD}}} > 0) / max by ({KEY}) (container_spec_cpu_period{{{CAD}}} > 0)'
MEMORY = f'max by ({KEY}) (container_memory_working_set_bytes{{{CAD}}})'
MEMLIMIT = f'max by ({KEY}) (container_spec_memory_limit_bytes{{{CAD}}} > 0)'
CPU_UTIL = f'({CPU}) / ({QUOTA})'
MEM_UTIL = f'({MEMORY}) / ({MEMLIMIT})'
SCRAPE = 'up{job=~"trg31-.*"}'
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

    row("État immédiat · vérifier les sources avant toute interprétation")
    band(("Cibles joignables", "stat", [(SCRAPE,"{{job}} · {{instance}}")],
          "1 si le dernier scrape a réussi. Les cibles disparues nécessitent un contrôle d’inventaire."),
         ("Cycles de l’agent", "stat", [("trg31_agent_up", "{{nodename}}")],
          "1 si le dernier cycle complet est assez récent et sans erreur signalée."),
         ("Pods suivis et autorisés", "stat",
          [(SIZES[0],"suivis · {{nodename}}"), (SIZES[1],"autorisés · {{nodename}}")],
          "Instantané du cycle. Une émission reste distincte d’un test de connexion."))

    row("Contrôleur · calcul, publication et admission")
    band(("Décisions calculées", "ops",
          [("sum by (backend,state) (rate(trg31_decisions_total[1m]))","{{backend}} · {{state}}")],
          "Par seconde. A compte les transitions, B et C les générations. Aucune preuve du datapath."),
         ("Publication du canal", "short",
          [("trg31_operational","{{backend}} · {{operational}}")],
          "Dernière opération acquittée sur le canal. Une valeur applied ne prouve aucun rejet."),
         ("Admission des Pods", "ops",
          [("sum by (result) (rate(trg31_admissions_total[1m]))","{{result}}"),
           ("sum(rate(trg31_admission_malformed_total[1m]))","mal formées")],
          "Requêtes par seconde. Une admission refusée peut être attendue."))
    band(("Durée de réconciliation", "s",
          [(f"histogram_quantile({q},sum by (le,backend) (rate(trg31_reconcile_duration_seconds_bucket[2m])))",
            "p"+str(int(100*q))+" · {{backend}}") for q in (0.50,0.95,0.99)],
          "Estimations par histogramme. Les temporisations entre deux cycles sont exclues."),
         ("Temporisation après erreur", "s",[("trg31_backoff_seconds","{{backend}}")],
          "Zéro en scrutation normale."),
         ("Erreurs du contrôleur", "ops",
          [("rate(trg31_reconcile_failures_total[1m])","{{backend}} · réconciliation"),
           ("rate(trg31_trace_failures_total[1m])","trace")],
          "Les défauts de chronométrage ou de sortie invalident une preuve temporelle."))

    row("Agent C · contrôle local, volumes et baux")
    band(("Échéance minimale restante", "s",
          [("trg31_agent_lease_seconds and (trg31_agent_allowed_pods > 0)","{{nodename}}")],
          "Minimum des autorisations encore ouvertes. Aucune courbe si aucun bail n’est actif."),
         ("Travail en attente", "short",
          [("trg31_agent_queue_depth","Pods · {{nodename}}"),("trg31_queue_depth","minuteur · {{backend}}")],
          "L’agent compte les Pods restant dans son cycle. Le contrôleur indique un minuteur armé (0 ou 1)."),
         ("Observations de l’agent", "ops",
          [("sum by (result) (rate(trg31_agent_events_total[1m]))","{{result}}")],
          "Une erreur et un refus peuvent recouvrir une même observation."))
    band(("Paquets observés", "pps",
          [("sum by (direction) (rate(trg31_agent_packets_total[1m]))","{{direction}}")],
          "Différences depuis les premiers instantanés, agrégées par sens."),
         ("Rejets locaux", "pps",
          [("sum by (direction) (rate(trg31_agent_drops_total[1m]))","{{direction}}")],
          "Toutes les connexions concernées. Aucun port ni identifiant de flux dans ces séries."),
         ("Part des paquets refusés", "percentunit",
          [("sum by (direction) (rate(trg31_agent_drops_total[1m])) / (sum by (direction) (rate(trg31_agent_packets_total[1m])) > 0)", "{{direction}}")],
          "Rejets divisés par les paquets observés. Dénominateur nul omis."))

    row("Vérificateur · dernier rapport déposé, après analyse")
    band(("Verdict exporté", "stat",
          [('trg31_verifier_verdict{'+VJOB+'} == 1', "{{verdict}}")],
          "Un verdict ancien peut rester publié. Comparer à l’âge du fichier."),
         ("Problèmes détectés", "stat", [('trg31_verifier_issues{'+VJOB+'}',"problèmes")],
          "Nombre de problèmes de ce dernier rapport uniquement."))
    band(("Délais relatifs à T0", "s",
          [('trg31_verifier_delay_seconds{'+VJOB+'}', "{{marker}}")],
          "Observation hors ligne, répétée jusqu’au remplacement du fichier. T2_lo et T2_hi sont des bornes."),
         ("Âge du fichier de verdict", "s",[(AGE,"{{instance}}")],
          "Horloge du collecteur de texte. Ce n’est pas l’âge de la décision."))

    row("Consommation · kubelet cAdvisor")
    leg = "{{namespace}} / {{pod}} · {{container}}"
    note = "Une limite absente ou non positive supprime le ratio. Ne pas interpréter une série absente comme zéro."
    band(("CPU consommé", "cores", [(CPU, leg)], "Secondes CPU par seconde sur une minute."),
         ("Quota CPU", "cores", [(QUOTA, leg)], "Rapport quota sur période. "+note),
         ("CPU sur quota", "percentunit", [(CPU_UTIL,leg)], note))
    band(("Mémoire active", "bytes", [(MEMORY,leg)], "Working set observé par conteneur."),
         ("Plafond mémoire", "bytes", [(MEMLIMIT,leg)], "Vérifier la représentation des valeurs illimitées."),
         ("Mémoire sur plafond", "percentunit", [(MEM_UTIL,leg)], note))
    band(*[(title, "Bps", [('sum by (namespace,pod) (rate(container_network_'+k+'_bytes_total{job="trg31-cadvisor",pod!=""}[1m]))',
                             "{{namespace}} / {{pod}}")],
             "Trafic du Pod, interfaces agrégées. Aucun lien individuel avec les rejets.")
           for k,title in (("receive","Débit reçu"),("transmit","Débit émis"))])
    return dict(uid="trg31-defence", title="TRG 3.1 · Révocation et contrôle local", tags=["TRG","3.1"],
                schemaVersion=39,version=1,editable=False,timezone="utc",refresh="10s",
                time=dict(**{"from":"now-30m","to":"now"}),panels=panels)

def pod_job(name, port):
    def meta(key):
        return "__meta_kubernetes_pod_"+key
    def keep(key, pattern):
        return dict(action="keep", source_labels=[meta(key)], regex=pattern)
    config = dict(job_name="trg31-"+name,
                  kubernetes_sd_configs=[dict(role="pod", namespaces=dict(names=[SYS]))],
                  sample_limit=5000, target_limit=32,
                  relabel_configs=[keep("phase","Running"), keep("label_app_kubernetes_io_name",name),
                                   keep("container_name",name), keep("ip","[0-9.]+"),
                                   dict(source_labels=[meta("ip")],target_label="__address__",
                                        regex="(.+)",replacement="${1}:"+str(port)),
                                   dict(source_labels=[meta("node_name")],target_label="nodename")],
                  metric_relabel_configs=[dict(source_labels=["__name__"],action="keep",regex="trg31_.*")])
    if name=="webhook":
        config.update(scheme="https", tls_config=dict(ca_file=CA+"webhook-ca.crt",
                                                      server_name="webhook."+SYS+".svc"),
                      fallback_scrape_protocol="PrometheusText0.0.4")
    return config


def prometheus():
    jobs = [pod_job("agent",9090),pod_job("controller",18080),pod_job("webhook",8443)]
    jobs.append(dict(job_name="trg31-cadvisor", scheme="https",metrics_path="/metrics/cadvisor",
                     scrape_interval="15s", scrape_timeout="8s",sample_limit=10000,
                     authorization=dict(credentials_file=TOKEN),tls_config=dict(ca_file=CA+"kubelet-ca.crt"),
                     static_configs=[dict(targets=["worker-a.invalid:10250","worker-b.invalid:10250"])],
                     metric_relabel_configs=[
                         dict(source_labels=["namespace"],action="keep",regex="trg31-(system|protected|controls)"),
                         dict(source_labels=["__name__"],action="keep",
                              regex="container_(cpu_usage_seconds_total|memory_working_set_bytes|spec_cpu_(quota|period)|spec_memory_limit_bytes|network_(receive|transmit)_bytes_total)")]))
    jobs.append(dict(job_name="trg31-verifier",scheme="https",scrape_interval="15s",sample_limit=64,
                     tls_config=dict(ca_file=CA+"verifier-ca.crt"),
                     static_configs=[dict(targets=["verifier.invalid:9100"])],
                     metric_relabel_configs=[
                         dict(source_labels=["__name__"],action="keep",
                              regex="trg31_verifier_.*|node_textfile_(mtime_seconds|scrape_error)")]))
    return {"global":dict(scrape_interval="5s",scrape_timeout="3s",evaluation_interval="5s"),
            "rule_files":["rules.yml"], "scrape_configs":jobs}


def rules():
    checks = [
        ("TargetDown", SCRAPE+" == 0", "15s", "critical", "Échec de collecte d’une cible TRG."),
        ("CycleStalled", "trg31_agent_up == 0", "10s","critical","Cycle de l’agent en défaut ou en retard."),
        ("LeaseShort", "(trg31_agent_lease_seconds < 3) and (trg31_agent_allowed_pods > 0)","0s","warning",
         "Un bail actif arrive à échéance. Contrôler le canal et le renouvellement."),
        ("ControllerFail", "increase(trg31_reconcile_failures_total[1m]) > 0","0s","warning",
         "Le contrôleur signale une erreur de réconciliation."),
        ("TraceLoss", "increase(trg31_trace_failures_total[1m]) > 0","0s","critical","Une trace temporelle manque."),
        ("AgentError", 'increase(trg31_agent_events_total{result="error"}[1m]) > 0',"0s","warning",
         "L’agent signale un problème de liaison ou de lecture."),
        ("AdmissionMalformed","increase(trg31_admission_malformed_total[1m]) > 0","0s","warning",
         "Une demande d’admission est mal formée."),
        ("ChannelNotApplied",'trg31_operational{operational=~"pending|failed"} == 1',"15s","critical",
         "Le canal ne confirme pas son application."),
        ("VerifierFailed",'trg31_verifier_verdict{job="trg31-verifier",verdict=~"failed|inconclusive"} == 1',
         "0s","warning","Le rapport ne confirme pas le blocage."),
        ("VerifierMissing",'absent(trg31_verifier_verdict{job="trg31-verifier"}) or absent(node_textfile_mtime_seconds{job="trg31-verifier",file=~"(.*/)?verdict[.]prom"}) or (node_textfile_scrape_error{job="trg31-verifier"} > 0)',
         "2m","warning","Verdict non exposé ou lecture du fichier en échec."),
        ("VerifierStale", "("+AGE+" > 3600) or ("+AGE+" < 0)", "30s","warning",
         "Le dépôt du rapport remonte à plus d’une heure ou son horloge est incohérente."),
        ("CpuPressure","("+CPU_UTIL+") > 0.9","2m","warning","CPU supérieur à 90 % du quota."),
        ("MemoryPressure","("+MEM_UTIL+") > 0.9","2m","warning","Mémoire active supérieure à 90 % du plafond."),
    ]
    for kind in ("agent","controller","webhook"):
        checks.append((kind.title()+"Absent",'absent(up{job="trg31-'+kind+'"})',"15s","critical",
                       "Aucune cible découverte pour "+kind+"."))
    rules = [dict(alert="TRG31"+name,expr=expr,labels=dict(severity=severity),
                  annotations=dict(summary=summary), **{"for":hold})
             for name,expr,hold,severity,summary in checks]
    return dict(groups=[dict(name="trg31-c",interval="5s",rules=rules)])


def documents():
    source = dict(name="TRG 3.1",uid=UID,type="prometheus",access="proxy",
                  url="http://prometheus:9090",editable=False,isDefault=False,jsonData=dict(timeInterval="5s"))
    provider = dict(name="TRG 3.1",orgId=1,folder="TRG 3.1",type="file",disableDeletion=True,
                    allowUiUpdates=False,updateIntervalSeconds=30,options=dict(path="/var/lib/grafana/dashboards"))
    return {"grafana/provisioning/datasources/trg31.yaml":dict(apiVersion=1,datasources=[source]),
            "grafana/provisioning/dashboards/trg31.yaml":dict(apiVersion=1,providers=[provider]),
            "grafana/dashboards/trg31.json":dashboard(),
            "prometheus/prometheus.yml":prometheus(), "prometheus/rules.yml":rules()}


if __name__=="__main__":
    root = Path(__file__).resolve().parent
    for name,value in documents().items():
        target = root/name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(value,ensure_ascii=False,indent=2)+"\n", encoding="utf-8")
