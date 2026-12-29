"""Rejouer les diagnostics réels avant et après intervention, séparément de P2."""
import hashlib
import json
from pathlib import Path
import re
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import diagnostic as d


# Scellements issus du lot 2f23927. Le constat UAC est antérieur à la sortie du programme.
PREVIOUS = {
    "d5": "abea6d36a8cd87ae263eb62b17b1ecabcc89aa48bc094503ab05984f4f90953d",
    "off": "715acd9f20820349979846be8111ea5999d1099a8493c57d451f942563ed9d5d",
}
ORIGINAL = "3f367a043076cc34dee5380a4d5e7a5a23aaa27d72f7995157424834736de2bc"
CAMPAIGN = "trg-kind-20261228t1329z-3b4e2d1"


def check_history(src, info):
    parent = src.parents[1]
    d.need(all(d.sha(src / f / "recu.json") == pin for f, pin in PREVIOUS.items()), "diagnostic antérieur modifié")
    original = {k: info[k] for k in ("uac", "previous", "environment", "cold", "archive", "installers", "target_before")}
    data = json.dumps(original, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    d.need(hashlib.sha256(data).hexdigest() == ORIGINAL, "preuve antérieure à l’intervention modifiée")
    env = info["environment"]
    d.need(info["previous"] == dict(desktop_build="4.82.0.233772", engine="29.6.1"), "environnement initial")
    d.need(info["backup_verified"] is True and info["tracing_removed"] is True, "sauvegarde ou diagnostic")
    d.need(env["role"] == "required_before_admission" and env["engine"] == "29.10.2"
           and env["desktop_build"] == "4.103.0.249122", "version cible")
    d.need(info["target_before"] == d.sha(parent / "checks/cible-avant.json"), "identité avant arrêt")
    path = parent / "v2.3" / CAMPAIGN / "protocol.yaml"
    d.need(d.read(path)["amendment"]["environment"] == env, "écart de version")
    return d.sha(path)


def check_update(src, info, results, protocol):
    register = d.read(src.parent / "prequalification/sessions.json")
    sessions = register["sessions"]
    reason = register["new_session_unavailable"]
    d.need([x["id"] for x in sessions[:2]] == ["historique", "s01"], "refus historiques absents")
    changed = info["installed"]
    identity = info["identity_verified"]
    d.need(type(changed) is bool and type(identity) is bool, "état de l’intervention")
    if info["installer_exit"] is None:
        pending = info["uac"]
        d.need(not changed and not identity and pending["installer_pending"] and pending["consent_pending"]
               and not pending["backend"] and "UAC prompt" in pending["event"]
               and pending["executable"] == info["previous"]["desktop_build"] and not info["observed_after"]
               and not info.get("observed_engine") and not info.get("admission_ready"), "état Windows incohérent")
        d.need(len(results) == len(sessions) == 2 and reason == "elevation_windows_en_attente",
               "collecte sans admission")
        return
    env = info["environment"]
    d.need(changed and type(info["installer_exit"]) is int and info["installer_exit"] == 0
           and info["observed_after"] == env["desktop_build"] and info["observed_engine"] == env["engine"],
           "installation et versions observées discordantes")
    d.need(len(results) == 3, "diagnostic à chaud D6 absent")
    addresses = info["changed_node_ips"]
    ready = info["admission_ready"]
    d.need(type(addresses) is int and 0 <= addresses <= 3 and type(ready) is bool,
           "état des nœuds ou de l’admission")
    waiting = src.parents[1] / "checks/cible-en-attente.json"
    if not ready:
        d.need(len(sessions) == 2 and isinstance(reason, str) and re.fullmatch(r"[a-z0-9_-]{1,64}", reason)
               and reason == info["admission_reason"] and reason != "elevation_windows_en_attente",
               "préqualification ou motif incompatible avec l’arrêt avant admission")
        state = d.read(waiting)
        d.need(not identity and state["reason"] == reason and state["eligible"] is False
               and state["phase"] == "paused_after_update" and state["protocol"] == protocol,
               "état de la cible incompatible avec la suspension")
    else:
        d.need(identity and info["admission_reason"] is None and not waiting.exists(), "identité avant admission")
        target = d.read(src.parents[1] / "checks/cible-apres.json")
        d.need(target["protocol"] == protocol and target["nodes"] == 3
               and all(target[k] is True for k in ("docker_ids_verified", "agent_uids_match",
                                                   "namespace_uids_match", "versions_verified")),
               "identité de la cible non établie")
    if len(sessions) > 2:
        d.need(ready and reason is None and sessions[2]["id"] == "s02" and sessions[2]["directory"] == "s02",
               "séance sans admission")
        readings = src.parent / "prequalification/s02/releves.csv"
        d.need(d.sha(readings) == sessions[2]["samples_sha256"]
               and int(d.rows(readings)[0]["utc_ns"]) > results[-1][3][-1]["u"], "préqualification avant D6")


def build(src, out):
    info = d.read(src / "intervention.json")
    files = info["series"]
    d.need(files in (["d5", "off"], ["d5", "off", "d6"])
           and set(x.name for x in src.iterdir()) == set(files + ["intervention.json"]), "séries de diagnostic")
    protocol = check_history(src, info)
    results = [d.analyze(src / n, 1601) for n in files]
    d.need(all(x[0]["count"] == 1601 and x[0]["suspend"] == 0
               and abs(x[3][-1]["a"] - 160_000_000_000) < 100_000_000 for x in results), "durée des relevés")
    d.need(all(a[3][-1]["u"] < b[3][0]["u"] for a, b in zip(results, results[1:])),
           "diagnostics entrelacés ou réutilisés")
    check_update(src, info, results, protocol)
    out.mkdir(parents=True, exist_ok=False)
    d.csvfile(out / "amplitudes.csv", [r[0] for r in results])
    d.csvfile(out / "appels.csv", [e for r in results for e in r[2]])
    d.csvfile(out / "sauts.csv", [e for r in results for e in r[1]])
    d.graph(results, out / "horloge.svg")
    old = info["previous"]
    observed = [(old["desktop_build"], old["engine"]), ("arrêté", "arrêté")]
    lines = ["# Interruption de Docker Desktop et horloge WSL", "",
             "Le [reçu de l’intervention](../../export/docker/intervention.json) distingue la version proposée et la version observée. La branche 4.99.0 [annonce une correction des vidages de cache DNS sous WSL](https://docs.docker.com/desktop/release-notes/#4990). Cette note ne garantit aucune amplitude UTC.", ""]
    if info["installed"]:
        observed.append((info["observed_after"], info["observed_engine"]))
        lines += [f"Le programme d’installation signé par Docker Inc. a renvoyé le code {info['installer_exit']}. "
                  f"Docker Desktop est passé de {old['desktop_build']} à {info['observed_after']} et Engine de "
                  f"{old['engine']} à {info['observed_engine']}. L’attente d’élévation Windows consignée dans le reçu est antérieure à cette installation.",
                  "", "D5 précède l’arrêt de Docker. OFF couvre l’arrêt. D6 mesure l’horloge à chaud après redémarrage."]
    else:
        lines += ["Version proposée et signée par Docker Inc. — Desktop 4.103.0. Code de sortie du programme d’installation indisponible, confirmation Windows en attente."]
    lines += ["", info["outcome"], "",
              "| Diagnostic | Début UTC | Desktop | Engine | Amplitude, ms | Variations > 1 ms | Associées à initd | Appels chronyd |",
              "|---|---|---|---|---:|---:|---:|---:|"]
    for (r, *_), (desktop, engine) in zip(results, observed, strict=True):
        lines.append(f"| {r['series'].upper()} | {r['start'][:19].replace('T', ' ')} | {desktop} | {engine} | "
                     f"{d.ms(r['span_ns'])} | {r['large_changes']} | {r['by_initd']} | {r['chronyd']} |")
    lines += ["", "![Dérive et sauts de temps](horloge.svg)", "",
              "Chaque diagnostic couvre 160 secondes, avec 1 601 lectures ciblées à 100 ms. Pour chaque UTC, les bornes soustraient le temps monotone lu juste après puis juste avant. L’amplitude est le maximum des bornes hautes moins le minimum des bornes basses. [Les variations](sauts.csv) sont appariées à des appels réussis sans réutilisation. [Les appels](appels.csv) distinguent lectures, réglages progressifs et sauts. La proximité temporelle ne prouve pas une cause unique.",
              "", info["sync"], ""]
    if info["installed"]:
        before, off, warm = (r[0] for r in results)
        lines += [f"D6 moins D5 vaut {d.ms(warm['span_ns']-before['span_ns'])} ms pour l’amplitude. "
                  f"D6 moins OFF vaut {d.ms(warm['span_ns']-off['span_ns'])} ms. "
                  "Ces fenêtres successives ne permettent pas d’isoler l’effet de la mise à jour des autres changements de charge et de configuration.",
                  "", "## Conditions de reprise", "",
                  f"Nombre de nœuds dont l’adresse IP a changé au redémarrage — {info['changed_node_ips']} sur 3."]
        if info["admission_ready"]:
            lines += ["L’identité de la cible a été vérifiée. Le résultat de la préqualification reste indépendant de D6."]
        else:
            lines += [f"L’admission est suspendue avant préqualification (motif « {info['admission_reason']} »). "
                      "Aucune nouvelle séance ni tentative P2 ne résulte de l’installation."]
        lines += [""]
    lines += ["Les traces de diagnostic ont été retirées. Seule la [préqualification](../prequalification/sessions.csv) de 481 lectures à 250 ms pendant 120 s peut autoriser la collecte. Le contrôle de 5 ms s’applique aussi à chaque essai. Ces diagnostics ne comptent ni comme pilotes ni comme essais P2.",
              "", info["next_action"], ""]
    (out / "DIAGNOSTIC.md").write_text("\n".join(lines), encoding="utf-8")


if __name__ == "__main__":
    build(Path(sys.argv[1]).resolve(), Path(sys.argv[2]))
