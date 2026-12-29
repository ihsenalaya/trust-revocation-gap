"""Separate full-wave surveillance from the per-digest convergence deadline."""
NS=10**9
class Window:
    def __init__(self):
        self.origin=self.last=self.closing=None
        self.resets=0
    def observe(self,pods,ready,cut):
        if not pods or pods.get("status")!="OK" or pods.get("returncode")!=0 or not pods.get("event_id"):
            self.origin=self.last=self.closing=None
            self.resets+=1
            return False
        lo,hi=pods["start"]["mono_ns"],pods["end"]["mono_ns"]
        if hi<lo or (self.last is not None and hi<=self.last):raise ValueError("Pods clock")
        if self.last is not None and hi-self.last>750_000_000:
            self.resets+=1
            self.origin=self.closing=None
        self.last=hi
        if not ready or pods["result"]:
            if self.origin is not None:self.resets+=1
            self.origin=self.closing=None
            return False
        if self.origin is None:self.origin=max(cut,hi)
        if lo>=self.origin+3*NS:
            self.closing=pods["event_id"]
            return True
        return False
    def result(self,pods):
        return dict(origin_mono_ns=self.origin,closing_event=self.closing,final_pods=pods["event_id"],
                    lower_ns=None if self.origin is None else pods["start"]["mono_ns"]-self.origin,
                    resets=self.resets,strict=bool(self.closing))

def audit(rows,slots,track):
    """Use only the sampled state, without trusting the live summaries."""
    tracks={s:track()for s in slots}
    window=Window()
    scaled=revoked=set()
    pods=state=dep=None
    for row in rows:
        kind=row["name"]
        if kind=="pods":
            pods=row
            seen={p["slot"] for p in row["result"]}
            for k,t in tracks.items():t.add(row,k in seen)
        elif kind=="assessments":
            state=row
            revoked={k for k,v in row["result"].items() if v["state"]=="REVOKED" and v["action"]=="evict"}
        elif kind=="deployments":
            dep=row
            scaled={k for k,v in row["result"].items() if v["desired"]==0 and v["marker"]=="true"}
        elif kind=="follow_cycle":
            if not (pods and state and dep) or row["result"]["pods"]!=pods["event_id"]:raise ValueError("cycle identity")
            cut=max(state["end"]["mono_ns"],dep["end"]["mono_ns"])
            ready=revoked==scaled==set(slots) and all(t.confirmed for t in tracks.values())
            window.observe(pods,ready,cut)
            if row["result"]["window"]!=window.result(pods):raise ValueError("replay discrepancy")
    if window.last is None or window.last!=pods["end"]["mono_ns"]:raise ValueError("missing final cycle")
    out=window.result(pods)
    out["last_lower_ns_by_stream"]={key:(r["start"]["mono_ns"]-window.origin if window.origin is not None else None)
                                    for key,r in (("pods",pods),("assessments",state),("deployments",dep))}
    out["last_event_by_stream"]={key:r["event_id"] for key,r in (("pods",pods),("assessments",state),("deployments",dep))}
    out["sensitivity_all_start_3s"]=bool(out["strict"] and all(v is not None and v>=3*NS for v in out["last_lower_ns_by_stream"].values()))
    return out
