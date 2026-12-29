"""Relecture intégrale des bornes d'horloge P2. Pas de nouvelle sonde."""
from pathlib import Path
import csv,datetime,json,hashlib,statistics,sys
import calendar
import importlib.util
import re
import io

def require(test,reason):
    if not test:raise ValueError(reason)
def read(p):
    return parse(content(p))
def at(ns):
    return datetime.datetime.fromtimestamp(ns//10**9,datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%S')+f'.{ns%10**9:09d}Z'
def historical(src,out):
    r=read(src/'recu.json')
    before,after=[read(src/('charge-'+s+'.json')) for s in ('avant','apres')]
    windows=[read(src/('host-'+s+'.json'))for s in ('avant','apres')]
    require(not out.exists(),'destination occupée')
    with (src/'releves.csv').open(newline='')as f:
        samples=[{k:int(v)for k,v in x.items()}for x in csv.DictReader(f)]
    require([row['index']for row in samples]==list(range(481)),'population')
    u=[row['utc_ns']for row in samples]
    l=[row['offset_min_rel_ns']for row in samples]
    h=[row['offset_max_rel_ns']for row in samples]
    # Les deux bornes de chaque lecture sont translatées du même décalage.
    require(l[0]==0 and all(x<=y for x,y in zip(l,h)),'borne inversée')
    require(all(u[i]-h[i]>u[i-1]-l[i-1]for i in range(1,len(u))),'ordre')
    require(before['end']['utc_ns']<=u[0]<u[-1]<=after['at']['utc_ns'],'époque')
    # Calculer les différences sur les entiers d'origine, sans perte de précision.
    dt=[u[i]-u[i-1]-(l[i]+h[i]-l[i-1]-h[i-1])/2 for i in range(1,len(u))]
    span=max(h)-min(l)
    require(span==r['received_span_ns'] and r['journal_before']==r['journal_after'],'reçu')
    require(before['source']==r['source']==after['source'],'horloge')
    require((span<=5000000) is r['accepted'],'seuil')
    require(r['step']=='prequalification' and r['rc']==75 and r['accepted'] is False and r['entered_collect'] is False,'étape du refus')
    # Repérage descriptif des bonds supérieurs à 1 ms. Les 481 lectures entrent dans le test de 5 ms.
    jumps=[]
    for i in range(1,len(samples)):
        lo=l[i]-h[i-1];hi=h[i]-l[i-1]
        if lo>1000000 or hi< -1000000:
            jumps.append(dict(index=i,left=at(u[i-1]),right=at(u[i]),min_ns=lo,max_ns=hi))
    cpu=[b-a for a,b in zip(before['cpu'],after['cpu'])]
    report=dict(count=len(u),period_target_ns=250000000,period_min_ns=min(dt),period_median_ns=statistics.median(dt),period_max_ns=max(dt),
        duration_mono_midpoints_ns=sum(dt),duration_utc_ns=u[-1]-u[0],max_call_width_ns=max(b-a for a,b in zip(l,h)),
        max_offset_span_ns=span,threshold_ns=5000000,passed=r['accepted'],shell_exit=r['rc'],start=at(u[0]),end=at(u[-1]),jumps=jumps,
        cpu_busy_percent_excluding_iowait=round(100*(1-(cpu[3]+cpu[4])/sum(cpu)),3),
        ntp_packets=int(after['ntp']['Packet count'])-int(before['ntp']['Packet count']),
        host_events_in_interval=[x for x in windows[-1]['system_events']if at(u[0])<x['utc']<at(u[-1])],
        guest_events_in_interval=[x for e in after['journal'].values() for x in e['last'] if u[0]<=x['utc_us']*1000<=u[-1]])
    # Recalcul de sensibilité, distinct de la préqualification du jour.
    with (src.parents[1]/'checks/horloges-relatives.csv').open(newline='')as f:
        previous=list(csv.DictReader(f))
    historical=[]
    for receipt in sorted({x['receipt'] for x in previous if x['receipt'].startswith('p2-clock-')}):
        series=[x for x in previous if x['receipt']==receipt]
        bounds=[(int(x['offset_min_ns']),int(x['offset_max_ns']))for x in series]
        require(all(a<=b for a,b in bounds),'historique inversé')
        variations=[max(b for a,b in bounds[i:i+481])-min(a for a,b in bounds[i:i+481]) for i in range(len(bounds)-480)]
        historical.extend(variations)
    report['previous_windows']=dict(count=len(historical),passed=sum(x<=5000000 for x in historical),min_span_ns=min(historical),max_span_ns=max(historical))
    out.mkdir()
    with (out/'controle.json').open('x')as f:json.dump(report,f,indent=2,ensure_ascii=False)
    top=(max(10,span//1000000)//20+1)*20
    svg=['<svg xmlns="http://www.w3.org/2000/svg" width="960" height="420" viewBox="0 0 960 420">',
         '<title>Qualification P2 sur 120 secondes</title><rect width="100%" height="100%" fill="white"/>',
         '<g font-family="DejaVu Sans,sans-serif" fill="#133249"><text x="36" y="41" font-weight="700" font-size="24">P2    Évolution de l’écart UTC − temps monotone</text>',
         '<text x="36" y="70" font-size="16">Variation en millisecondes par rapport à la première lecture. Les 481 relevés sont conservés.</text>']
    y=lambda v:338-230*v/top
    for v in range(0,top+1,20):
        svg += [f'<path d="M92 {y(v):.2f}H905" stroke="#e0e6ea"/><text x="78" y="{y(v)+5:.2f}" text-anchor="end">{v}</text>']
    for i in range(5):svg.append(f'<text x="{92+813*i/4}" y="363" text-anchor="middle">{30*i} s</text>')
    svg.append(f'<path d="M92 {y(5):.2f}H905" stroke="#b04614" stroke-width="2" stroke-dasharray="6 4"/>')
    pts=' '.join(f'{92+813*i/480:.2f},{y((x+z)/2e6):.2f}'for i,(x,z)in enumerate(zip(l,h)))
    svg.append(f'<polyline points="{pts}" fill="none" stroke="#126479" stroke-width="3"/>')
    svg.append('<text x="36" y="398" fill="#ad4215">Seuil d’amplitude sur la fenêtre entière    5 ms</text>')
    svg.append(f'<text x="905" y="398" text-anchor="end" font-weight="700">Amplitude observée    {span/1e6:.6f} ms</text></g></svg>')
    (out/'horloge.svg').write_text('\n'.join(svg)+'\n',encoding='utf-8')


# Les deux refus 2.2 sont scellés indépendamment du manifeste de reprise.
CAMPAIGN = "trg-kind-20261228t1329z-3b4e2d1"
PROTOCOL = "dcdf45a146c4e85f52db74d6ea1958424997b2ceaebc6566f73a3fe54cf8b69b"
OLD_RECEIPT = "934f3e6f4ba27eea8bbdae80304d550cbbe8b0c33e0f25e6df8b4675d15570e3"
OLD_SAMPLES = "5b40e7ffde141cf0d6ccb3df328b4c56726f98d447fbff92629e4196b0e57720"
S01_RECEIPT = "bc737a4449e096f10cfd858863c178f4e4eaa2f306fc183704890fc8e86776c5"
S01_SAMPLES = "d461624121429372a9c1498b041810920e0a834de8dd8df7eba35f9188a94ba1"
PREFIX = {"historique": (OLD_RECEIPT, OLD_SAMPLES), "s01": (S01_RECEIPT, S01_SAMPLES)}
LIMIT = 5_000_000
PERIOD = 250_000_000
N = 481
WIDTH = (N - 1) * PERIOD
FIELDS = ["index", "utc_ns", "offset_min_rel_ns", "offset_max_rel_ns"]


def content(path):
    require(path.is_file() and not path.is_symlink(), "pièce manquante ou lien symbolique")
    return path.read_bytes()


def parse(data):
    def pairs(xs):
        require(len(xs) == len(dict(xs)), "clé JSON en double")
        return dict(xs)
    def invalid(_):
        raise ValueError("nombre non fini")
    obj = json.loads(data, object_pairs_hook=pairs, parse_constant=invalid)
    require(type(obj) is dict, "objet attendu")
    return obj


def integer(x):
    require(type(x) is int, "entier requis")
    return x


def fingerprint(x):
    require(isinstance(x, str) and re.fullmatch("[0-9a-f]{64}", x), "empreinte invalide")
    return x


def sha(path):
    return hashlib.sha256(content(path)).hexdigest()


def csv_table(path):
    return csv.reader(io.StringIO(content(path).decode("utf-8"), newline=""), strict=True)


def utc_interval(stamp):
    """La précision publiée peut aller de la seconde à la nanoseconde."""
    match = re.fullmatch(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.([0-9]{1,9}))?(Z|\+00:00)", stamp)
    require(match, "horodatage UTC")
    dt = datetime.datetime.strptime(match[1], "%Y-%m-%dT%H:%M:%S")
    digits = match[2] or ""
    lo = calendar.timegm(dt.timetuple()) * 10**9 + int(digits.ljust(9, "0"))
    return lo, lo + 10**(9 - len(digits)) - 1


def measure(path):
    vals = list(csv_table(path))
    require(len(vals) == N + 1 and vals[0] == FIELDS, "481 mesures complètes requises")
    observations = []
    for i, row in enumerate(vals[1:]):
        require(len(row) == 4 and all(re.fullmatch(r"-?[0-9]{1,20}", x) for x in row),
                "lecture entière incomplète")
        k, u, lo, hi = map(int, row)
        require(k == i and lo <= hi and (k or lo == 0), "index, origine ou bornes")
        observations.append((u, lo, hi))
    utc, low, high = map(list, zip(*observations))
    # UTC est lue entre deux appels monotones. L'origine retirée est commune à la série.
    left = [u - h for u, h in zip(utc, high)]
    right = [u - l for u, l in zip(utc, low)]
    require(all(a > b for a, b in zip(left[1:], right)), "bornes non ordonnées")
    doubled = [a + b for a, b in zip(left, right)]
    # Une lecture doit appartenir à son créneau de 250 ms, sans ambiguïté au demi-pas.
    # Contrôle de grille sur les entiers, indépendant du seuil d'amplitude à 5 ms.
    for i in range(1, N):
        expected = 2 * PERIOD * i
        require(abs(doubled[i] - doubled[0] - expected) < PERIOD, "cadence hors créneau")
    duration2 = doubled[-1] - doubled[0]
    require(abs(duration2 - 2 * WIDTH) < PERIOD, "durée hors fenêtre")
    span = max(high) - min(low)
    dt = [b - a for a, b in zip(doubled, doubled[1:])]
    report = dict(count=N, period_target_ns=PERIOD, period_min_ns=min(dt) / 2,
                  period_median_ns=statistics.median(dt) / 2, period_max_ns=max(dt) / 2,
                  duration_mono_midpoints_ns=duration2 / 2, duration_utc_ns=utc[-1] - utc[0],
                  max_call_width_ns=max(h - l for h, l in zip(high, low)),
                  max_offset_span_ns=span, threshold_ns=LIMIT, passed=(span <= LIMIT),
                  start=at(utc[0]), end=at(utc[-1]))
    return report, utc, low, high, doubled


def authorized(root):
    """En mode isolé, charger le vérificateur voisin et lui passer la racine des preuves."""
    source = Path(__file__).resolve().with_name("lineage.py")
    require(source.is_file() and not source.is_symlink(), "vérificateur de filiation absent")
    spec = importlib.util.spec_from_file_location("lineage", source)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.authorized(root)


def validate_receipt(folder, entry, seen, protocol, launcher, previous_end):
    name = entry["id"]
    old = name == "historique"
    receipt_path, samples_path = folder / "recu.json", folder / "releves.csv"
    rs, ss = sha(receipt_path), sha(samples_path)
    require(entry["receipt_sha256"] == rs and entry["samples_sha256"] == ss, "empreinte de session")
    if name in PREFIX:
        require((rs, ss) == PREFIX[name], "refus historique altéré")
    r = read(receipt_path)
    for k in ("measurement_sha256", "launcher_sha256", "log_sha256", "journal_before", "journal_after"):
        fingerprint(r[k])
    for key in (("id", name), ("receipt", rs), ("samples", ss), ("measurement", r["measurement_sha256"])):
        require(key not in seen, "session ou relevé réutilisé")
        seen.add(key)
    require(r["step"] == "prequalification" and r["protocol"] == protocol
            and r["launcher_sha256"] == launcher, "protocole ou lanceur différent")
    require(re.fullmatch("[a-zA-Z0-9_-]{1,48}", r["source"]), "source inconnue")
    rc = integer(r["rc"])
    require(0 <= rc <= 255 and type(r["entered_collect"]) is bool, "état de commande")
    report, utc, low, high, times = measure(samples_path)
    start, stop = utc_interval(r["utc_start"]), utc_interval(r["utc_end"])
    require(start[0] <= min(utc) <= max(utc) <= stop[1] and utc[0] < utc[-1],
            "relevés hors de la session")
    if previous_end:
        require(start[0] >= previous_end[0] and utc[0] > previous_end[1], "sessions hors ordre")
    require(integer(r["received_span_ns"]) == report["max_offset_span_ns"]
            and r["accepted"] is report["passed"], "décision contradictoire")
    reason = "accepted" if report["passed"] else "span_exceeded"
    if old:
        require(rc == 75 and not report["passed"] and r["entered_collect"] is False,
                "refus historique non reproduit")
    else:
        require(r["campaign"] == CAMPAIGN and r["id"] == name and r["samples_sha256"] == ss,
                "identité de campagne ou session")
        require(r["source_after"] == r["source"] and r["journal_measured"] == r["journal_before"],
                "source ou journal modifié pendant la préqualification")
        require(r["reason"] == reason, "motif non reproduit")
    if not report["passed"]:
        require(not r["entered_collect"] and rc != 0, "collecte après refus")
    if not r["entered_collect"]:
        require(rc != 0 and r["journal_before"] == r["journal_after"],
                "journal ou commande incompatible avec une collecte absente")
    row = dict(id=name, start=report["start"], end=report["end"], source=r["source"], count=N,
               max_offset_span_ns=report["max_offset_span_ns"], threshold_ns=LIMIT,
               passed=report["passed"], reason=reason, entered_collect=r["entered_collect"],
               shell_exit=rc, journal_before=r["journal_before"], journal_after=r["journal_after"],
               graph="horloge.svg" if old else name + "/horloge.svg")
    report.update(row)
    report.update(receipt_sha256=rs, samples_sha256=ss)
    return dict(row=row, receipt=r, report=report, times=times, low=low, high=high,
                end=(stop[0], utc[-1]))


def journal_links(journal, runs):
    """Lire le contrat public des préfixes. La concordance recoupe aussi le journal scellé."""
    links, seen = {}, set()
    require(journal["schema"] == "p2-journal/1" and journal["prefix_verified"] is True
            and journal["stable_under_lock"] is True, "journal non vérifié ou instable")
    parts = journal["sessions"]
    require(len(parts) == len(runs), "journal ou session absent")
    digest = fingerprint(journal["reference_sha256"])
    size = integer(journal["reference_bytes"])
    require(size > 0, "journal historique vide")
    for run, part in zip(runs, parts):
        row, receipt = run["row"], run["receipt"]
        name = row["id"]
        require(part["receipt_sha256"] == run["report"]["receipt_sha256"]
                and part["entered_collect"] is row["entered_collect"], "reçu ou entrée en collecte")
        before, after = integer(part["before_bytes"]), integer(part["after_bytes"])
        require(part["id"] == name and row["journal_before"] == part["before_sha256"] == digest
                and row["journal_after"] == part["after_sha256"] and size == before <= after,
                "rupture de préfixe du journal")
        if name != "historique":
            require(integer(receipt["journal_before_bytes"]) == before
                    and integer(receipt["journal_after_bytes"]) == after, "taille du journal")
        additions = part["attempts"]
        require(type(additions) is list and bool(additions) == (before < after)
                and (before == after) == (digest == part["after_sha256"]),
                "empreinte ou longueur contradictoire")
        if not row["entered_collect"]:
            require(not additions and before == after, "essai sans entrée en collecte")
        if additions:
            require(row["passed"] and row["entered_collect"] and after > before,
                    "essai sans préqualification acceptée")
        for a in additions:
            aid = a["alias"]
            require(re.fullmatch(r"A[0-9]{6}", aid) and aid != "A000001" and aid not in seen,
                    "tentative dupliquée ou historique substituée")
            seen.add(aid)
            links[aid] = (name, a)
        digest, size = part["after_sha256"], after
    require(digest == journal["final_sha256"] and size == integer(journal["final_bytes"]),
            "fin du journal différente")
    return links


def attempt_rows(root, links):
    """Contrôler l’horloge de chaque tentative du rejeu P2, y compris les clôtures invalides."""
    raw = content(root / "export/p2/attempts.jsonl")
    attempts = [parse(line) for line in raw.splitlines()]
    summary = list(csv.DictReader(io.StringIO(content(root / "synthese/p2/attempts.csv").decode("utf-8"))))
    require(len(attempts) == len(summary) == len(links) + 1 and
            [x["id"] for x in attempts] == ["A000001", *links], "couverture temporelle")
    rows = []
    for a, verdict in zip(attempts, summary):
        aid = a["id"]
        if aid == "A000001":
            session = "incident_initial"
            stage, trial, status = "pilot", 1, "invalid"
        else:
            session, part = links[aid]
            canonical = json.dumps(a, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
            require(hashlib.sha256(canonical).hexdigest() == part["observation_sha256"],
                    "horloges détachées du journal de la session")
            stage, trial, status = part["stage"], integer(part["trial"]), part["status"]
        require(stage in ("pilot", "main") and status in ("invalid", "failed", "ok", "censored")
                and verdict["stage"] == a["stage"] == stage and verdict["trial"] == str(trial)
                and integer(a["trial"]) == trial and verdict["id"] == aid
                and a["private"]["status"] == verdict["status"] == status, "liaison d’essai")
        epoch = a["epoch"]
        offsets = [integer(epoch["utc_ns"]) - integer(epoch["mono_ns"])]
        same, faults = True, 0
        require(a["probes"] and a["clock_id"], "mesure de tentative absente")
        for p in a["probes"]:
            same = same and p["clock_id"] == a["clock_id"]
            start, end = integer(p["start_utc_ns"]), integer(p["end_utc_ns"])
            left, right = integer(p["start_mono_ns"]), integer(p["end_mono_ns"])
            offsets.append(start - left)
            res = integer(p["utc_resolution_ns"])
            require(res > 0 and right >= left, "horloge de sonde")
            faults += int(end < start or abs((end - start) - (right - left)) > max(LIMIT, 3 * res))
        span = max(offsets) - min(offsets)
        stable = same and span <= LIMIT and faults == 0
        require(verdict["clock_limit_ns"] == str(LIMIT) and verdict["clock_span_ns"] == str(span)
                and verdict["clock_valid"] == str(stable) and (stable or status == "invalid"),
                "continuité de tentative non reproduite")
        if aid == "A000001":
            require(span == 49_619_590 and same and not stable and a["t0"] is None,
                    "incident initial altéré")
        rows.append(dict(session=session, alias=aid, stage=stage, trial=trial, status=status,
                         samples=len(a["probes"]), clock_span_ns=span, threshold_ns=LIMIT,
                         same_clock=same, discontinuities=faults, clock_valid=stable))
    return rows


def graph(run):
    """Toutes les bornes, sans lissage et sur les instants monotones observés."""
    low, high, times = run["low"], run["high"], run["times"]
    row = run["row"]
    floor = min(low)
    ceiling = max(max(high) - floor, LIMIT)
    top = 1.10 * ceiling
    def x(i):
        return 84 + 824 * (times[i] - times[0]) / (times[-1] - times[0])
    def y(v):
        return 334 - 234 * (v - floor) / top
    def pts(series, indexes):
        return " ".join(f"{x(i):.2f},{y(series[i]):.2f}" for i in indexes)
    def fr(v, ndigits):
        return f"{v:.{ndigits}f}".replace(".", ",")
    spread = fr((max(high) - floor) / 10**6, 6)
    result = "Acceptée" if row["passed"] else "Refusée"
    svg = ['<svg xmlns="http://www.w3.org/2000/svg" width="960" height="445" viewBox="0 0 960 445">',
           '<title>Qualification P2 sur la grille de 120 secondes</title>',
           '<rect width="100%" height="100%" fill="white"/>',
           '<g font-family="DejaVu Sans,sans-serif" fill="#133249">',
           f'<text x="36" y="39" font-size="24" font-weight="700">P2 · {row["id"]} · Écart UTC − temps monotone</text>',
           '<text x="36" y="67" font-size="15">Les 481 intervalles sont rapportés à la plus petite borne. Axe vertical en millisecondes.</text>']
    for i in range(5):
        h = i * ceiling / 4
        yy = y(floor + h)
        svg.append(f'<path d="M84 {yy:.2f}H908" stroke="#d7e2ea"/>')
        svg.append(f'<text x="73" y="{yy+5:.2f}" text-anchor="end" font-size="13">{fr(h/10**6,2)}</text>')
    for i in range(5):
        svg.append(f'<text x="{84+i*206}" y="361" text-anchor="middle" font-size="14">{30*i} s</text>')
    band = pts(low, range(N)) + " " + pts(high, reversed(range(N)))
    points = pts([(a+b)/2 for a,b in zip(low, high)], range(N))
    svg.extend([f'<polygon points="{band}" fill="#9ad7d8"/>',
                f'<polyline points="{points}" stroke="#126479" fill="none" stroke-width="2.1"/>',
                f'<path d="M84 {y(floor+LIMIT):.2f}H908" stroke="#a34522" stroke-width="2" stroke-dasharray="6 4"/>',
                '<text x="36" y="396" font-size="15" fill="#a34522">Seuil d’amplitude de la fenêtre complète · 5 ms</text>',
                f'<text x="915" y="396" font-size="17" font-weight="700" text-anchor="end">{result} · {spread} ms</text>',
                '<text x="36" y="424" font-size="13">La ligne représente le milieu des bornes. Le calcul du seuil utilise les bornes extrêmes.</text>',
                '</g></svg>'])
    return "\n".join(svg) + "\n"


def save_json(path, obj):
    with path.open("x", encoding="utf-8", newline="\n") as f:
        json.dump(obj, f, ensure_ascii=False, indent=2, allow_nan=False)
        f.write("\n")


def save_table(path, rows):
    with path.open("x", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=tuple(rows[0]), lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)


def review(src):
    root = src.parents[1].resolve()
    require(src.is_dir() and not src.is_symlink(), "dossier des sessions")
    reg = read(src / "sessions.json")
    sessions = reg["sessions"]
    require(reg["schema"] == "p2-prequalification/1" and type(sessions) is list and sessions,
            "manifeste de sessions incomplet")
    unavailable = reg["new_session_unavailable"]
    require(len(sessions) >= len(PREFIX), "deux refus historiques requis")
    if len(sessions) == len(PREFIX):
        require(isinstance(unavailable, str) and re.fullmatch(r"[a-z0-9_-]{1,64}", unavailable),
                "absence de nouvelle session non motivée")
    else:
        require(unavailable is None, "absence de session contradictoire")
    old_launcher = sha(root / "analyse/requalifier-p2.sh")
    if len(sessions) > len(PREFIX):
        protocol = fingerprint(authorized(root))
        launcher = sha(root / "analyse/requalifier-p2-23.sh")
        require(protocol != PROTOCOL and launcher != old_launcher, "reprise sans changement de version")
    seen, runs, end = set(), [], None
    for i, entry in enumerate(sessions):
        name = f"s{i:02d}" if i else "historique"
        directory = name if i else "."
        require(entry["id"] == name and entry["directory"] == directory,
                "ordre ou répertoire de session")
        folder = src / directory
        require(not folder.is_symlink() and folder.is_dir(), "répertoire de session absent")
        version, script = (PROTOCOL, old_launcher) if name in PREFIX else (protocol, launcher)
        run = validate_receipt(folder, entry, seen, version, script, end)
        end = run["end"]
        runs.append(run)
    actual = {f.name for f in src.iterdir() if f.is_dir() or f.is_symlink()}
    require(actual == {e["directory"] for e in sessions[1:]}, "session non enregistrée")
    links = journal_links(read(root / "checks/journal.json"), runs)
    attempts = attempt_rows(root, links)
    return runs, attempts, unavailable


def replay(src, out):
    require(not out.exists() and not out.is_symlink() and src.resolve() not in out.resolve().parents,
            "destination neuve obligatoire")
    runs, attempts, unavailable = review(src)
    # Les deux fichiers historiques sont régénérés à l'identique, à côté des séries ultérieures.
    historical(src, out)
    for run in runs[1:]:
        folder = out / run["row"]["id"]
        folder.mkdir()
        save_json(folder / "controle.json", run["report"])
        (folder / "horloge.svg").write_text(graph(run), encoding="utf-8")
    rows = [r["row"] for r in runs]
    save_table(out / "sessions.csv", rows)
    save_table(out / "temporalite.csv", attempts)
    save_json(out / "sessions.json", dict(sessions=rows, new_session_unavailable=unavailable))


def main(argv):
    if len(argv) != 2:
        print("Usage   qualification.py export/prequalification SORTIE_NEUVE", file=sys.stderr)
        return 3
    try:
        replay(*(Path(v) for v in argv))
    except (ValueError, KeyError, TypeError, OSError, ArithmeticError, csv.Error, IndexError,
            RecursionError, AttributeError, ImportError, RuntimeError):
        print("P2 · Préqualification incohérente, preuve manquante ou destination indisponible.",
              file=sys.stderr)
        return 3
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
