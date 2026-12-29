"""Raccordement P2 des journaux privés aux seules observations diffusables.

export vérifie les octets sous verrou. verify recalcule les liens publics depuis
les reçus et manifestes, sans prétendre relire des octets privés non diffusés.
"""
import argparse
import collections
import contextlib
import csv
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re

# Références de l'archive e6fff33. Les CSV sont figés par lignes et noms de
# colonnes, indépendamment de la convention de fins de lignes.
BASE = "f754198b9050a893e38096d2d3a8cbddf5aa28c00997b35c4419a1a1ce8ffd82"
PROTO = "dcdf45a146c4e85f52db74d6ea1958424997b2ceaebc6566f73a3fe54cf8b69b"
ORIGIN = "b52412e1fa439ab5a7c39e4f76f4d459db586803e0277a0f9bde2576ae3ec8dd"
REFUSAL = "934f3e6f4ba27eea8bbdae80304d550cbbe8b0c33e0f25e6df8b4675d15570e3"
READINGS = "5b40e7ffde141cf0d6ccb3df328b4c56726f98d447fbff92629e4196b0e57720"
TRIALS = "88e0167d0de75a856483f779001b0ab5c64595e866556c2df408298cf5d25183"
PROOFS = "4d675156b442be219e968f33ddd4b49bef63b4c3250385ebffed2673e15dc882"
TERMINAL = ("ok", "failed", "censored")
CAMPAIGN = "trg-kind-20261228t1329z-3b4e2d1"
PARENT_BYTES = 892952
BEFORE_UPDATE = "8c981132d457eaee7a266a58158c0bbbcc6e6d366dc91e590e009ced5ba07c63"
OLD_TARGET = "31ff2264050c712197f314fb6363a49e2a2814a2bbcfb2b370f219e832839f65"
UAC = "elevation_windows_en_attente"
CHANGED = "cible_modifiee_apres_mise_a_jour"
PARENT_COMMIT = "3989f96f3d2b30f2c4966cdd38c3dfc43410580f"
S01_RECEIPT = "bc737a4449e096f10cfd858863c178f4e4eaa2f306fc183704890fc8e86776c5"
S01_SAMPLES = "d461624121429372a9c1498b041810920e0a834de8dd8df7eba35f9188a94ba1"


def check(ok, why):
    if not ok:
        raise ValueError(why)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def decode(raw):
    def pairs(items):
        obj = dict(items)
        check(len(obj) == len(items), "clé JSON dupliquée")
        return obj
    return json.loads(raw, object_pairs_hook=pairs)


def load(path):
    return decode(path.read_bytes())


def table(path):
    with path.open(encoding="utf-8", newline="") as stream:
        r = csv.DictReader(stream)
        data = list(r)
        check(r.fieldnames and len(set(r.fieldnames)) == len(r.fieldnames) and
              all(None not in row and None not in row.values() for row in data), "CSV incomplet ou ambigu")
        return data


def hashed(value):
    return isinstance(value, str) and re.fullmatch("[0-9a-f]{64}",value) is not None


def boundary(n, digest):
    check(type(n) is int and n > 0 and hashed(digest), "taille ou empreinte du journal")
    return n,digest


def load_support(root, relative):
    file = root/"analyse"/relative
    check(file.is_file() and not file.is_symlink(), "code public de vérification absent")
    spec = importlib.util.spec_from_file_location("verified_"+file.stem,file)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def authorized_protocol(root):
    """Le reçu de version couvre le parent et son journal. Ne pas importer le pilote privé."""
    origin = load(root/"checks/base-3989f96.json")
    check(origin["commit"]==PARENT_COMMIT and origin["reference_journal"]==BASE,
          "référence 3989f96")
    public = root/"v2.3"/CAMPAIGN/"protocol.yaml"
    child = load_support(root,"lineage.py").authorized(root)
    check(hashed(child) and child != PROTO and sha(public.read_bytes())==child, "autorisation 2.3")
    protocol = load(public)
    parent = root/"v2.2"/CAMPAIGN/"protocol.yaml"
    check(sha(parent.read_bytes())==PROTO and protocol["campaign"]==CAMPAIGN and
          protocol["version"]=="2.3-kind" and protocol["previous_protocol_sha256"]==PROTO and
          protocol["parent_journal_sha256"]==BASE and protocol["parent_journal_bytes"]==PARENT_BYTES and
          canonical(protocol["p2"])==canonical(load(parent)["p2"]), "filiation ou plan P2 modifié")
    return child


def replayed(root, observations):
    api = load_support(root,"p2/replay.py")
    try:
        plan = list(api.records(root/"export/p2/plan.jsonl"))
        return api.reconcile(plan,observations)[0]
    except api.Invalid as exc:
        raise ValueError("preuves P2 non recevables") from exc


def receipts(root, size):
    """Chaque session repart exactement du dernier point vérifié."""
    c = root/"checks"
    directory = root/"export/prequalification"
    manifest = load(directory/"sessions.json")
    plan = root/"v2.2"/CAMPAIGN/"protocol.yaml"
    check(sha(plan.read_bytes()) == PROTO, "protocole")
    check(sha((c/"origine.json").read_bytes()) == ORIGIN and
          load(c/"origine.json")["reference_journal"] == BASE, "reçu historique 34f4612")
    source = load(c/"base-e6fff33.json")
    check(source["commit"].startswith("e6fff33") and source["reference_journal"] == BASE,
          "référence e6fff33")
    check(load(c/"point-reprise.json")["journal"] == BASE == load(c/"signatures-p2.json")["journal"],
          "référence du point 08")
    rows = manifest["sessions"]
    check(rows and manifest["schema"]=="p2-prequalification/1", "index de préqualification")
    check(size==PARENT_BYTES and len(rows)>=2, "préfixe historique ou séance s01 absente")
    child = authorized_protocol(root) if len(rows)>2 else None
    tip = boundary(size, BASE)
    result = []
    for i,entry in enumerate(rows):
        sid = "historique" if not i else f"s{i:02d}"
        rel = "." if not i else sid
        check(entry["id"] == sid and entry["directory"] == rel, "séquence de sessions")
        folder = directory/rel
        blob = (folder/"recu.json").read_bytes()
        stamp = sha(blob)
        samples = sha((folder/"releves.csv").read_bytes())
        check(stamp == entry["receipt_sha256"] and samples == entry["samples_sha256"],
              "empreintes de préqualification")
        r = decode(blob)
        check(r["protocol"] == (PROTO if i<=1 else child) and r["step"] == "prequalification" and
              type(r["accepted"]) is bool and type(r["entered_collect"]) is bool, "portée du reçu")
        if not i:
            check(stamp == REFUSAL and samples == READINGS and not r["accepted"] and
                  not r["entered_collect"] and r["rc"] == 75 and
                  r["journal_before"] == BASE == r["journal_after"], "refus historique altéré")
            before = after = tip
        else:
            before = boundary(r["journal_before_bytes"],r["journal_before"])
            after = boundary(r["journal_after_bytes"],r["journal_after"])
            check(r["id"]==sid and r["campaign"]==CAMPAIGN and r["samples_sha256"]==samples and
                  r["journal_measured"]==before[1] and before==tip, "chaîne des préfixes")
            if i==1:
                check(stamp==S01_RECEIPT and samples==S01_SAMPLES and not r["accepted"]
                      and not r["entered_collect"] and before==after==(PARENT_BYTES,BASE),
                      "séance s01 altérée")
            if r["entered_collect"]:
                check(r["accepted"] and 0 <= r["received_span_ns"] <= 5_000_000 and
                      r["source"] == r["source_after"], "collecte sans admission")
            else:
                check(before == after, "ajout en dehors de la collecte")
            check(after == before or (after[0] > before[0] and after[1] != before[1]),
                  "réécriture ou troncature du journal")
        result.append(dict(id=sid,before_bytes=before[0],before_sha256=before[1],
                           after_bytes=after[0],after_sha256=after[1],receipt_sha256=stamp,
                           entered_collect=r["entered_collect"],attempts=[]))
        tip = after
    return result,load(root/"v2.3"/CAMPAIGN/"protocol.yaml" if child else plan)


def proof_indices(rows, roster):
    index = collections.defaultdict(dict)
    for x in rows:
        a, path = x["attempt"], x["proof"]
        check(a in roster and path not in index[a] and hashed(x["sha256"]) and int(x["bytes"]) >= 0,
              "preuve absente, orpheline ou dupliquée")
        check(".." not in Path(path).parts and path.startswith(("logs/"+a+"-","raw/"+a+"/","pilots/"+a+"/")),
              "preuve hors périmètre")
        index[a][path] = x["sha256"]
    return index


def bind(row, observation, proofs, index, protocol=PROTO):
    attempt, stage = row["attempt"], row["stage"]
    number = int(observation["trial"])
    expected = f"p2-plan-{number:02d}"
    status = row["status"]
    terminal = status in TERMINAL
    receipt = row["receipt_sha256"]
    check(re.fullmatch(stage+"-"+expected+"-[0-9a-f]{12}",attempt) and
          status in (*TERMINAL,"invalid") and stage in ("pilot","main") and
          row["lane"] == row["exp"] == "p2" and row["trial"]==expected and row["protocol"]==protocol,
          "tentative non autorisée")
    check(observation["id"]==f"A{index:06d}" and observation["stage"]==stage and
          observation["private"]["status"]==status and observation["private"]["replayed"] is terminal and
          row["replayed_in_lane"]==row["verified_in_complete"]==str(terminal) and row["clean"]=="True",
          "rejeu ou statut non concordant")
    check(len(proofs)==int(row["evidence_files"])>0, "preuve manquante")
    core = sorted(k for k in proofs if not k.startswith("logs/"))
    raw = sha("".join(proofs[k]+"  "+k+"\n" for k in core).encode())
    check(core and raw==row["raw_manifest_sha256"] and
          proofs.get("logs/"+attempt+"-result.jsonl","")==receipt, "manifeste de tentative")
    if terminal:
        folder = ("pilots" if stage=="pilot" else "raw")+"/"+attempt+"/"
        check(hashed(receipt) and all(folder+file in proofs for file in (
              "p2.json","source/access.jsonl","client.jsonl","target.jsonl","witness.jsonl","cilium.jsonl")),
              "preuve terminale absente")
    return dict(alias=observation["id"],stage=stage,trial=number,status=status,
                public_record_sha256=sha(canonical(row)),observation_sha256=sha(canonical(observation)),
                manifest_sha256=raw,receipt_sha256=receipt or None)


def public_attempts(root):
    directory = root/"export"
    new = table(directory/"new-attempts.csv")
    evidence = table(directory/"proofs.csv")
    check(sha(canonical(new[:259])) == TRIALS and sha(canonical(evidence[:3342])) == PROOFS,
          "historique e6fff33 modifié")
    accepted = {v["attempt"] for v in new}
    check(len(accepted)==len(new) and all(r["lane"]=="p2" for r in new[259:]),"ajout ou doublon hors P2")
    indexed = proof_indices(evidence,accepted)
    rows = [x for x in new if x["lane"]=="p2"]
    observations = [decode(s) for s in (directory/"p2/attempts.jsonl").read_bytes().splitlines()]
    check(len(observations)==len(rows)==len(new)-258,"effectif P2")
    sessions = load(directory/"prequalification/sessions.json")["sessions"]
    child = authorized_protocol(root) if len(sessions)>2 else None
    check(child is not None or len(rows)==1,"ajout sans séance 2.3")
    verdicts = replayed(root,observations)
    check(len(verdicts)==len(rows),"population P2 non rejouée")
    outcome = {}
    last = {}
    next_trial = 1
    results = []
    for i,(r,o) in enumerate(zip(rows,observations,strict=True),1):
        current = PROTO if i==1 else child
        check(r["version"]==("2.2-kind" if i==1 else "2.3-kind"),"version P2 incohérente")
        link = bind(r,o,indexed[r["attempt"]],i,current)
        check((i==1 and "origin" not in o) or (i>1 and o["origin"]["campaign"] == CAMPAIGN),
              "origine de tentative altérée")
        native = verdicts[i-1]
        check(native["private_match"] is True and native["id"]==o["id"] and
              native["status"]==r["status"],"réconciliation du verdict P2")
        n,stage,status = link["trial"], link["stage"], link["status"]
        key = stage,n
        check(r["retry_of"]==last.get(key,"") and key not in outcome,"reprise non autorisée")
        if stage == "pilot":
            check(n in (1,4) and (n==1 or outcome.get(("pilot",1))==("ok","POLICY_BLOCK_OBSERVED")),
                  "ordre ou condition du pilote")
        else:
            check(outcome.get(("pilot",1))==("ok","POLICY_BLOCK_OBSERVED") and
                  outcome.get(("pilot",4))==("ok","CONTROL_OK") and n==next_trial<=40, "ordre ou qualification du principal")
        if status in TERMINAL:
            outcome[key] = status,native["p2"]
            next_trial += int(stage=="main")
        last[key] = r["attempt"]
        results.append((r,link))
    return results


def validate_append(block, attempt_rows, plan, used):
    """Séquence native d'une tentative P2, y compris le nettoyage et le rejeu ou l'incident."""
    check(block and block.endswith(b"\n"),"appendice incomplet")
    items = [decode(s) for s in block.splitlines()]
    pos = 0
    links = []
    while pos < len(items):
        check(pos+5<=len(items) and attempt_rows,"tentative sans correspondance")
        start,owned,end,clean,terminal = items[pos:pos+5]
        row,link = attempt_rows.popleft()
        status = row["status"]
        final = "incident" if status=="invalid" else "replayed"
        check([x["tag"] for x in items[pos:pos+5]]==["start","owned","end","clean",final],
              "événement imprévu")
        for item in items[pos:pos+5]:
            check(item["campaign"]==CAMPAIGN and item["event"] not in used
                  and re.fullmatch("[0-9a-f]{32}",item["event"]), "événement invalide ou dupliqué")
            used.add(item["event"])
        key = ("lane","trial","attempt","stage","protocol","namespace","plan")
        check(all(start[k]==owned[k]==end[k] for k in key) and
              all(start[k]==row[k] for k in key[:5]) and
              start["plan"]==plan["p2"][link["trial"]-1] and end["status"]==status,
              "population, plan ou résultat discordants")
        check((start["retry_of"] or "")==row["retry_of"] and start["utc"]==row["utc"] and
              (end["mono_ns"]-start["mono_ns"])/1e9==float(row["duration_s"]) and
              end.get("error","")==row["reason"],"date, reprise ou incident discordant")
        check(clean["uid"]==owned["uid"] and clean["namespace"]==start["namespace"]==
              "trg-"+row["attempt"].rsplit("-",1)[1],"nettoyage non lié")
        check(all(terminal[k]==start[k] for k in ("lane","stage","trial")) and
              (terminal.get("attempt")==row["attempt"] if final=="replayed" else
               "attempt" not in terminal and terminal.get("error")==end.get("error")), "fin non liée")
        links.append(link)
        pos += 5
    return links


def stable_read(path):
    check(not path.is_symlink() and path.is_file(), "journal ordinaire requis")
    def stamp(s):
        return s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns
    with path.open("rb") as f:
        first = stamp(os.fstat(f.fileno()))
        data = f.read()
        check(first==stamp(os.fstat(f.fileno()))==stamp(path.stat()) and first[2]==len(data),
              "journal modifié pendant la lecture")
    return first,data


@contextlib.contextmanager
def locked(path, fd, journal):
    """Verrou exclusif hérité ou acquis directement sur le fichier de session existant."""
    import fcntl
    expected = journal.parent.parent/"tmp/session.lock"
    check(expected.is_file() and not expected.is_symlink(), "verrou de session absent")
    with contextlib.ExitStack() as stack:
        if path is not None:
            check(fd is None and path.is_file() and not path.is_symlink(),"verrou incorrect")
            fd = stack.enter_context(path.open("rb")).fileno()
        check(fd is not None and os.path.samestat(expected.stat(),os.fstat(fd)),"descripteur de verrou étranger")
        # Avec un FD hérité, ne jamais retirer le verrou détenu par le lanceur.
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        yield


def private_links(reference, current, sessions, plan, attempts):
    check(reference.endswith(b"\n") and sha(reference)==BASE and current.startswith(reference),
          "le journal historique n'est pas un préfixe intact")
    used = {decode(line)["event"] for line in reference.splitlines()}
    expected = collections.deque(attempts[1:])
    for s in sessions:
        a,b = s["before_bytes"],s["after_bytes"]
        check(a<=b<=len(current) and sha(current[:a])==s["before_sha256"] and
              sha(current[:b])==s["after_sha256"],"préfixe de session altéré")
        if a!=b:
            check(s["entered_collect"],"collecte interdite")
            s["attempts"] = validate_append(current[a:b],expected,plan,used)
    check(not expected and sessions[-1]["after_bytes"] == len(current),
          "tentative non documentée ou appendice hors session")


def summary(rows, size):
    last = rows[-1]
    return dict(schema="p2-journal/1",reference_sha256=BASE,reference_bytes=size,
                final_sha256=last["after_sha256"],final_bytes=last["after_bytes"],
                prefix_verified=True,stable_under_lock=True,sessions=rows)


def target_protocol(root, protocol, tip, count):
    """Séparer le constat d'identité après installation et l'admission des essais P2."""
    checks = root/"checks"
    old = sha((checks/"cible-avant.json").read_bytes())
    after = checks/"cible-apres.json"
    blob = (root/"export/docker/intervention.json").read_bytes()
    info = decode(blob)
    reason = load(root/"export/prequalification/sessions.json")["new_session_unavailable"]
    check(old==info["target_before"]==BEFORE_UPDATE, "contrôle antérieur à la mise à jour")
    pending = checks/"cible-en-attente.json"
    if info["installed"] is True:
        check(type(info["installer_exit"]) is int and info["installer_exit"]==0 and
              info["observed_after"]=="4.103.0.249122" and info["observed_engine"]=="29.10.2" and
              type(info["changed_node_ips"]) is int and 0<=info["changed_node_ips"]<=3,
              "observation après mise à jour incohérente")
        if info["admission_ready"] is True:
            # La permutation des IP dynamiques ne prouve ni un changement d'UID ni sa stabilité.
            target = load(after)
            check(not pending.exists() and info["identity_verified"] is True and
                  info["admission_reason"] is None and target["protocol"]==protocol and
                  target["nodes"]==3 and all(target[k] is True for k in (
                      "docker_ids_verified","agent_uids_match","namespace_uids_match","versions_verified")),
                  "admission sans vérification de la cible 2.3")
            check((count>2 and reason is None) or (count==2 and isinstance(reason,str) and
                  re.fullmatch("[a-z0-9_-]{1,64}",reason) and reason not in (UAC,CHANGED)),
                  "motif d'absence de séance incompatible avec l'admission")
            return protocol
    # Sans validation 2.3, les deux reçus 2.2 demeurent exclusivement historiques.
    check(pending.is_file(), "reçu de suspension absent")
    state = load(pending)
    check(count==2 and tip==BASE==state["journal"] and state["eligible"] is False and
          info["identity_verified"] is False and state["protocol"]==protocol and
          state["prior_target"]==sha(after.read_bytes())==OLD_TARGET and state["before"]==old and
          state["reason"]==reason and load(checks/"complete.json")["complete"] is False,
          "suspension et historique incompatibles")
    if info["installed"] is False:
        check(state["phase"]=="paused_before_admission" and reason==UAC and
              info["installer_exit"] is None and info["observed_after"] is None and
              not info.get("observed_engine") and not info.get("admission_ready"),
              "ancienne attente Windows incohérente")
    else:
        check(info["installed"] is True and info["admission_ready"] is False and
              state["phase"]=="paused_after_update" and reason==info["admission_reason"]==CHANGED and
              state["intervention_sha256"]==sha(blob) and type(state["docker_ids_verified"]) is bool and
              type(state["nodes_checked"]) is int and state["nodes_checked"]==3 and
              type(state["changed_node_ips"]) is int and state["changed_node_ips"]==info["changed_node_ips"] and
              state["prequalification_started"] is False and state["collection_started"] is False,
              "suspension postérieure à la mise à jour incohérente")
    return PROTO


def public_check(root, value):
    """Relier chaque ajout vérifié en privé à une et une seule tentative publique."""
    count = value["reference_bytes"]
    expected, _ = receipts(root,count)
    roster = public_attempts(root)
    remaining = collections.deque(roster[1:])
    for x,s in zip(expected,value["sessions"],strict=True):
        check(isinstance(s["attempts"],list) and
              bool(s["attempts"]) == (x["before_bytes"]<x["after_bytes"]),
              "séance sans appendice ou tentative supplémentaire")
        for link in s["attempts"]:
            check(remaining and x["entered_collect"],"tentative sans séance admise")
            rec = remaining.popleft()[1]
            check(canonical(rec)==canonical(link),"liaison de tentative non reproductible")
            x["attempts"].append(rec)
    check(not remaining and canonical(summary(expected,count))==canonical(value),
          "table des liens incohérente")
    tip = value["final_sha256"]
    check(tip == load(root/"export/status.json")["journal"] ==
          (root/"checks/journal.sha256").read_text().strip(), "empreinte finale périmée")
    status_path = root / 'export/status.json'
    current = status_path.is_file() and load(status_path).get('version') == '2.3-kind'
    last_protocol = authorized_protocol(root) if current or len(expected)>2 else PROTO
    check(current or (len(expected)==2 and not (root/"checks/cible-en-attente.json").exists()),
          "intervention ou séance hors version 2.3")
    if current:
        last_protocol = target_protocol(root,last_protocol,tip,len(expected))
    for pos,digest in (("avant",BASE),("apres",tip)):
        receipt = load(root/"checks"/("cible-"+pos+".json"))
        check(receipt["journal"]==digest and receipt["journal_unchanged"] is True and
              receipt["pending"]==0 and receipt["protocol"]==(PROTO if pos=="avant" else last_protocol), "journal instable pendant le contrôle de cible")
    return value


def verify(root):
    return public_check(root,load(root/"checks/journal.json"))


def export(root, reference, current, dest, lock=None, lock_fd=None):
    check(not dest.exists() and not dest.is_symlink(),"destination déjà occupée")
    check(current.name=="attempts.jsonl" and current.parent.name=="logs", "journal courant absent")
    with locked(lock,lock_fd,current):
        ref = stable_read(reference)
        latest = stable_read(current)
        sessions,plan = receipts(root,len(ref[1]))
        private_links(ref[1],latest[1],sessions,plan,public_attempts(root))
        report = public_check(root,summary(sessions,len(ref[1])))
        check(stable_read(reference)==ref and stable_read(current)==latest,
              "journal changé pendant la vérification sous verrou")
        with dest.open("x", encoding="utf-8") as file:
            json.dump(report,file,indent=2,sort_keys=True)
            file.write("\n")
        return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    cmd = parser.add_subparsers(dest="action",required=True)
    priv = cmd.add_parser("export")
    for key in ("root","reference","current","dest"):
        priv.add_argument(key,type=Path)
    opt = priv.add_mutually_exclusive_group(required=True)
    opt.add_argument("--lock",type=Path)
    opt.add_argument("--lock-fd",type=int)
    cmd.add_parser("verify").add_argument("root",type=Path)
    opts = parser.parse_args()
    if opts.action=="export":
        result = export(opts.root,opts.reference,opts.current,opts.dest,opts.lock,opts.lock_fd)
    else:
        result = verify(opts.root)
    n = sum(len(x["attempts"]) for x in result["sessions"])
    print(f"{len(result['sessions'])} séance(s), {n} tentative(s) P2 ajoutée(s).")


if __name__=="__main__":
    try:
        main()
    except (OSError,ValueError,TypeError,KeyError,IndexError,AttributeError) as exc:
        # Ne divulguer aucune valeur de journal privé sur la sortie d'erreur.
        message = str(exc) if type(exc) is ValueError else type(exc).__name__
        raise SystemExit("Vérification du journal interrompue ("+message+")")

