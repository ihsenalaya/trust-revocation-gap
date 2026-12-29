"""P1/P4. Analyse hors ligne de sondages bornés. Aucun accès au cluster."""
from __future__ import annotations

import itertools
import math
import random
import re
import statistics
from collections import Counter

REF = "docker.io/library/busybox@sha256:73aaf090f3d85aa34ee199857f03fa3a95c8ede2ffd4cc2cdb5b94e566b11662"
PROFILES = {
    "default": (30, ["sleep", "3600"]),
    "grace0": (0, ["sleep", "3600"]),
    "sigterm": (30, ["sh", "-c", "trap 'exit 0' TERM; sleep 3600 & wait"]),
}
SECOND = 1_000_000_000
GAP = 750_000_000
INTERVAL = 250_000_000


def require(ok, msg):
    if not ok:
        raise ValueError(msg)


def blocks(seed, nodes=()):
    """Mêmes nœuds pour le triplet d'un bloc, une réplique par nœud si possible."""
    rng = random.Random(seed)
    orders = list(itertools.permutations(PROFILES)) * 5
    rng.shuffle(orders)
    if not nodes:
        return [list(order) for order in orders]
    require(len(nodes) == len(set(nodes)), "duplicate_node")
    nodes = sorted(nodes)
    rng.shuffle(nodes)
    return [[{"profile": p, "nodes": [nodes[(2 * i + j) % len(nodes)] for j in (0, 1)]}
             for p in order] for i, order in enumerate(orders)]


def digest(value):
    m = re.search(r"(?:\A|@|://)(sha256:[a-f0-9]{64})\Z", value or "")
    return m[1] if m else None


def verify_digests(digests):
    require(digests and all(digest(d) == d and d for d in digests), "missing_digest_mapping")
    require(digest(REF) in digests, "missing_historical_digest")


def api_items(reply, namespace, labels, digests):
    """Accepte la réponse de l'API /pods non paginée du namespace dédié.

    Aucun filtrage serveur par label. Conserver aussi les remplaçants du même
    digest hors du sélecteur. Ne pas conserver les champs env, les annotations,
    ni les paramètres de conteneurs tiers.
    """
    verify_digests(digests)
    require(namespace and labels and all(labels.values()), "unscoped")
    require(reply["kind"] == "PodList" and reply["apiVersion"] == "v1", "unexpected_kind")
    meta = reply["metadata"]
    require(meta["resourceVersion"] and not meta.get("continue") and
            meta.get("remainingItemCount", 0) in (None, 0), "partial_list")
    require(isinstance(reply["items"], list), "missing_items")
    result = []
    for pod in reply["items"]:
        m, spec, status = pod["metadata"], pod["spec"], pod["status"]
        require(m["namespace"] == namespace and m["uid"] and m["name"], "unexpected_scope")
        scoped = all(m.get("labels", {}).get(k) == v for k, v in labels.items())
        states = {c["name"]: c for c in status.get("containerStatuses", [])}
        for c in spec["containers"]:
            s = states.get(c["name"], {})
            expected, actual = digest(c["image"]), digest(s.get("imageID"))
            if not (scoped or expected in digests or actual in digests):
                continue
            require(expected in digests, "unexpected_image_spec")
            running = status["phase"] == "Running"
            if running:
                require(actual in digests and s.get("containerID"), "running_unverified_image")
            ready = any(v["type"] == "Ready" and v["status"] == "True" for v in status.get("conditions", []))
            result.append({
                "uid": m["uid"], "pod": m["name"], "node": spec.get("nodeName"), "scoped": scoped,
                "rs_uid": next((o["uid"] for o in m.get("ownerReferences", [])
                                if o.get("controller") and o["kind"] == "ReplicaSet"), None),
                "deleting": m.get("deletionTimestamp"), "delete_grace_s": m.get("deletionGracePeriodSeconds"),
                "grace_s": spec.get("terminationGracePeriodSeconds"), "phase": status["phase"],
                "name": c["name"], "command_ok": [key for key, (_, cmd) in PROFILES.items()
                                                  if cmd == c.get("command") and not c.get("args")],
                "plain": not (c.get("lifecycle") or spec.get("shareProcessNamespace") or
                              spec.get("hostPID") or spec.get("initContainers") or
                              spec.get("ephemeralContainers") or len(spec["containers"]) != 1),
                "image": c["image"], "image_id": s.get("imageID"),
                "cid": s.get("containerID", "").split("://")[-1], "restarts": s.get("restartCount"),
                "ready": ready and bool(s.get("ready")) and "running" in s.get("state", {}),
                "running": running,
            })
    return result


def baseline(pods, namespace, labels, profile, digests):
    rows = api_items(pods, namespace, labels, digests)
    require(len(rows) == 2 and len({r["uid"] for r in rows}) == 2 and
            len({r["cid"] for r in rows}) == 2 and len({r["rs_uid"] for r in rows}) == 1, "bad_population")
    for r in rows:
        require(r["scoped"] and r["rs_uid"] and r["node"] and r["running"] and
                r["ready"] and not r["deleting"] and r["restarts"] == 0 and
                re.fullmatch("[a-f0-9]{64}", r["cid"]), "stale_unready_or_restarted")
        require(r["plain"] and r["name"] == "app" and digest(r["image"]) == digest(REF) and
                r["grace_s"] == PROFILES[profile][0] and profile in r["command_ok"], "wrong_profile")
    return rows


def windows(samples, stable_ns=SECOND, gap_ns=GAP):
    """Un flux séquentiel par hôte, sonde, tentative, périmètre et démarrage.

    Chaque séquence d'absences reste accessible, y compris les transitoires.
    Pour une confirmation, imposer 1 s entre fin du premier appel et début
    du dernier. Une lecture lente, une erreur ou une lacune cassent la série.
    """
    require(stable_ns > 0 and gap_ns > 0, "bad_windows")
    prev = last_positive = current = scope = last_negative = None
    sequences, returns, costs, cadence = [], [], [], []
    unknown = holes = 0
    seen = set()
    for row in samples:
        key = tuple(row[k] for k in ("host", "boot", "attempt", "probe", "scope"))
        scope = scope or key
        require(scope == key and all(key), "stream_mismatch")
        start, end = row["start_ns"], row["end_ns"]
        require(0 < start <= end and (prev is None or start >= prev), "time_reversal")
        require(row["event"] and row["event"] not in seen, "duplicate_event")
        seen.add(row["event"])
        costs.append(end - start)
        if prev is not None:
            cadence.append(end - prev)
            if end - prev > gap_ns:
                holes += 1
                current = None
        prev = end
        state = row["state"]
        require(state in ("UNKNOWN", "PRESENT", "ABSENT"), "bad_state")
        if state == "UNKNOWN" or row["rc"] != 0 or row["error"] is not None or end - start > gap_ns:
            unknown += 1
            current = None
        elif state == "PRESENT":
            if last_negative is not None:
                returns.append({"after": last_negative["event"], "seen": row["event"]})
            current = last_negative = None
            last_positive = row
        else:
            if current is None:
                current = {"previous_presence": last_positive, "first": row, "confirmation": None}
                sequences.append(current)
            if not current["confirmation"] and start - current["first"]["end_ns"] >= stable_ns:
                current["confirmation"] = row
            last_negative = row
    require(bool(seen), "empty_stream")
    stable = next((s for s in sequences if s["confirmation"]), None)
    return {"stable": stable, "sequences": sequences, "reappearances": returns, "unknown": unknown,
            "n": len(seen), "gaps": holes, "cadence_median_ns": statistics.median(cadence) if cadence else None,
            "max_gap_ns": max(cadence, default=None), "cost_median_ns": statistics.median(costs)}


def project(samples, uid, cid=None):
    """Par réplique. Les erreurs ne sont jamais transformées en absence."""
    require(uid and cid != "", "unbound_replica")
    for r in samples:
        if r["state"] == "UNKNOWN":
            yield dict(r, scope=uid + "/" + (cid or "*"))
            continue
        items = [c for c in r["items"] if c["uid"] == uid and (cid is None or c["cid"] == cid)]
        yield dict(r, items=items, state="PRESENT" if any(c["running"] for c in items) else "ABSENT",
                   scope=uid + "/" + (cid or "*"))


def utc_bounds(row, clock):
    """clock[(host, boot)] = bornes (UTC de référence − horloge locale) en ns.

    L'appelant doit intégrer dérive avant/après, RTT, résolution et discontinuités.
    """
    offset = clock.get((row["host"], row["boot"]))
    if offset is None:
        return None
    require(offset[0] <= offset[1] and row["start_utc_ns"] <= row["end_utc_ns"], "clock_invalid")
    return [row["start_utc_ns"] + offset[0], row["end_utc_ns"] + offset[1]]


def endpoints(summary, clock):
    seq = summary["stable"]
    if not seq:
        return {"first": None, "confirmed": None, "cessation": None}
    first = utc_bounds(seq["first"], clock)
    confirmed = utc_bounds(seq["confirmation"], clock)
    last = utc_bounds(seq["previous_presence"], clock) if seq["previous_presence"] else None
    return {"first": first, "confirmed": confirmed, "cessation": [last[0], first[1]] if last and first else None}


def aggregate(endpoints_by_node, expected_nodes):
    """Dernière réplique. Une observation manquante interdit la borne globale."""
    require(expected_nodes and set(expected_nodes) == set(endpoints_by_node), "node_missing")
    result = {}
    for key in ("first", "confirmed", "cessation"):
        vals = [d[key] for d in endpoints_by_node.values()]
        result[key] = [max(col) for col in zip(*vals)] if all(vals) else None
    return result


def difference(a, b):
    if not (a and b):
        return None
    require(a[0] <= a[1] and b[0] <= b[1], "negative_interval")
    return [a[0] - b[1], a[1] - b[0]]


def order(bounds):
    if not bounds:
        return "missing"
    if bounds[1] < 0:
        return "before"
    if bounds[0] > 0:
        return "after"
    return "indeterminate"


def contrasts(api, cri, linux, t0, t_state):
    """Toutes les valeurs sont des intervalles en ns, dans un même référentiel UTC."""
    points = {"api_first": api["first"], "api_confirmed": api["confirmed"],
              "cri_first": cri["first"], "cri_confirmed": cri["confirmed"],
              "linux_stop": linux["cessation"]}
    result = {f"{k}_minus_{name}": difference(v, t)
              for k, v in points.items() for name, t in (("t0", t0), ("state", t_state))}
    for a, b in (("api_first", "cri_first"), ("api_confirmed", "cri_confirmed"),
                 ("api_confirmed", "cri_first"), ("api_first", "linux_stop"), ("cri_first", "linux_stop"),
                 ("api_confirmed", "linux_stop"), ("cri_confirmed", "linux_stop")):
        result[a + "_minus_" + b] = difference(points[a], points[b])
    return result


def paired(blocks_by_id, metric, draws=10000, seed=20261227):
    """Contraste grace0 − sigterm sur un seul résultat par bloc et profil.

    IC descriptif conservateur : enveloppe des percentiles bootstrap des deux
    bornes. Aucun point imputé aux blocs sans paire complète.
    """
    pairs = {}
    for key, block in blocks_by_id.items():
        delta = difference(block.get("grace0", {}).get(metric), block.get("sigterm", {}).get(metric))
        if delta:
            pairs[key] = delta
    vals = list(pairs.values())
    n = len(vals)
    result = {"total_blocks": len(blocks_by_id), "complete": n, "effects": pairs,
              "orders": dict(Counter(order(v) for v in vals)),
              "median_ns": [statistics.median(c) for c in zip(*vals)] if n else None, "ci95_ns": None}
    if n >= 2:
        require(draws >= 100, "too_few_draws")
        rng = random.Random(seed)
        boot = [[statistics.median(c) for c in zip(*rng.choices(vals, k=n))] for _ in range(draws)]
        lo, hi = zip(*boot)
        result["ci95_ns"] = [sorted(lo)[math.floor(0.025 * draws)], sorted(hi)[math.ceil(0.975 * draws) - 1]]
    return result

