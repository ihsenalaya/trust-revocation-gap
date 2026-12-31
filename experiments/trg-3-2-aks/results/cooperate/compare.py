"""Compare les reçus de rejeu publics pour les mêmes flux. Aucune déduction depuis un compteur noyau seul."""
import csv
import json
import sys
from pathlib import Path

here = Path(__file__).resolve().parent
writer = csv.writer(sys.stdout, lineterminator="\n")
writer.writerow("version worker flow slots success pre pre_ok confirmed_window window_ok received_in_window delivered_late_from_denial accepted_late_from_denial post post_ok T4_lower_ns T4_upper_ns gated_local measured_writes".split())
for sub in ("fresh", "resume2", "cooperate"):
    seen = set()
    for i in range(2):
        data = json.loads((here.parent / sub / ("worker%d.json" % i)).read_bytes())
        r = data["receipt"]
        if r["manifest"] != data["manifest_sha256"] or r["run"] in seen or r["clock_span_ns"] > 5_000_000:
            raise ValueError("identity or clock")
        seen.add(r["run"])
        if set(r["flows"]) != {d+"_"+t for d in ("in","out","control") for t in ("new","keep")}:
            raise ValueError("incomplete")
        for flow, f in sorted(r["flows"].items()):
            if f["scheduled"] != 80 or not (0 <= f["post_ok"] <= f["post"] <= 80 and 0 <= f["window_ok"] <= f["blocked_window"]):
                raise ValueError("counts")
            if sub in ("fresh","resume2"):
                a = r["application"][flow]
                if r["transport_reconnect"] or r["version"] != ("fresh-2" if sub=="resume2" else "fresh-1") or a["all_slots"]["probes"] != 80:
                    raise ValueError("protocol")
                if a["started_after_release"]["in_time_success"] != f["post_ok"]:
                    raise ValueError("post")
                if flow.endswith("_keep") and not flow.startswith("control"):
                    d = a["written_during_denial"]
                    if (d["delivered_after_release"], d["accepted_after_release"]) != (f["delayed_receipts"], f["delayed_accepted"]):
                        raise ValueError("receipt")
            if sub=="resume2" and flow.endswith("_keep"):
                sock = r["socket"][flow]
                if r["socket_observations"] != "verified" or not sock["constant_socket_cookie"] or sock["on_time_ok_after_release"] != f["post_ok"]:
                    raise ValueError("socket")
            local, writes = "", ""
            if sub=="cooperate":
                if r["transport_reconnect"] or r["version"] != "fresh-4" or not r["cooperative_only"] or r["local_refusals_credit_network"]:
                    raise ValueError("protocol")
                if r["pin"]!="sha256:4330b7419d7dfc8c81639742290c60f6cd1585d8b313ad0ca5b304fec86170c2" or r["source_digest"]!="sha256:c0f77c1c2fa6b52ed3586416a0703cece0410daff6f954c8b223c328f575dc8b" or r["explicit_grants_verified"]!=2:
                    raise ValueError("grants")
                if r["application"][flow]["started_after_release"]["in_time_success"] != f["post_ok"]:
                    raise ValueError("post")
                if flow in ("in_keep","out_keep"):
                    sock = r["socket"][flow]
                    if r["socket_observations"] != "verified" or not sock["constant_cookie"] or sock["post"]["successful"] != f["post_ok"]:
                        raise ValueError("socket")
                    local = sock["local_inside_denial"]
                    writes = sock["complete_wholly_in_denial"]
            b = f["stable"]["start_ns"] if f["stable"] else ["", ""]
            writer.writerow([sub, i, flow] + [f[k] for k in ("scheduled","ok","pre","pre_ok","blocked_window","window_ok","received_in_window","delayed_receipts","delayed_accepted","post","post_ok")] + b + [local,writes])
