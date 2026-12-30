"""Projection sans activation. Aucun appel Azure et aucun effet de bord."""
import argparse, json, sys, hashlib
from pathlib import Path
from decimal import Decimal as D, ROUND_CEILING
sys.path.insert(0,str(Path(__file__).resolve().parent))
import reconcile as rc
from estimate import require
HERE=Path(__file__).resolve().parents[1]
def money(x):
    return str(x.quantize(D('0.01'),rounding=ROUND_CEILING))
def summarize(home):
    paths={}
    def read(name):
        raw=(home/name).read_bytes()
        pin=hashlib.sha256(raw).hexdigest()
        paths[name]=pin
        return raw,pin
    seq=[read(x+'.json') for x in ('power','after-retirement','power-after-inventory','survey-0025')]
    charges=rc.reconcile(seq,read("retired.json"),read("stop-test.json"),read("not-started.json"),
                         ["dde","ddf","ddg","ddh","ddj","ddk","ddm"])
    q=json.loads(read("rates-30.json")[0],parse_float=D)
    require(q["region"]=="francecentral" and q["allocation"]["ceiling_usd"]==75,"scope")
    rates=q["rates_usd"]
    a=json.loads(seq[-1][0])
    require(a["target"]==[] and not a["aci"] and charges["retained_aci_count"]==0,"live_targets")
    sku={k["armSkuName"]:k for k in q["hourly_sku"]}
    require(len(sku)==len(q["hourly_sku"]) and all(
        v["currencyCode"]=="USD" and v["armRegionName"]=="francecentral" and v["unitOfMeasure"]=="1 Hour"
        and v["retailPrice"]>0 for v in sku.values()),"tariff")
    observed=D(charges["usd"]["observed_compute"])
    partial=observed+D(charges["usd"]["registry_elapsed"])
    elapsed=charges["clock"]["elapsed_seconds"]+sum(x["seconds"] for x in q["jobs"])
    # Upper bound on elapsed seconds before the field programme, including ACI startup.
    provision=3000+29+2100+3600+2*600
    initial=7200+1800
    units=150859+352*160+14400+34*230+17*160
    responses=[]
    for label,vm,os,egress in (("current_private_aci","Standard_D4as_v7","P6",True),
                              ("managed_no_aci","Standard_D4as_v7","P6",False),
                              ("ephemeral_private_aci","Standard_D4ads_v7","Ephemeral",True),
                              ("ephemeral_no_aci","Standard_D4ads_v7","Ephemeral",False),
                              ("lowmem_not_qualified","Standard_D4alds_v7","Ephemeral",False)):
        v=sku[vm]
        require(os=="P6" or v["ephem"]=="True" and int(v["nvme"])>=65536,"no_ephemeral_support")
        pair=2*v["retailPrice"]
        for disk in ("E6","E10","E15"):
            for days in (7,30,37):
                h=24*days
                monthly=D(days)/30
                fixed=dict(os_disk=2*rates["P6"]*monthly if os=="P6" else D(0),
                           csi=rates[disk]*monthly,registry=rates["registry_day"]*days,
                           ipv4_and_lb=(rates["lb_h"]+rates["public_ip_h"])*h,
                           nat_and_ip=(rates["nat_h"]+rates["public_ip_h"])*h if egress else D(0),
                           dns=D("0.50")*monthly,blob=2*50*rates["blob_GB_month"],
                           prior_compute=observed,operations=D("10"),future_preparation=D("1"))
                total=sum(fixed.values())
                max_h=max(D(0),(D(75)/D("1.05")-total)/pair)
                def project(seconds):
                    return money((total+pair*seconds/3600)*D("1.05"))
                responses.append(dict(variant=label,os=os,sku=vm,ram=int(v["ram"]),buffer=disk,days=days,
                    components_usd={k:str(x) for k,x in fixed.items()},two_nodes_hour_usd=str(pair),
                    no_nodes_usd=project(0),with_first_session_usd=project(initial),
                    central_usd=project(initial+units),stress_72h_usd=project(72*3600),
                    max_node_hours_under_75=str(max_h.quantize(D(".01"),rounding="ROUND_FLOOR")),
                    within_money=D(project(initial+units))<=75,admitted=False))
    return dict(schema="trg.aks.cost-windows/1",scope="planning_only",survey=a["survey_utc"],
      authorized=False,compute_active=False,metered_total=None,sources=paths,
      aci_count=charges["aci"]["count"],acr_count=charges["acr_tasks"]["count"],
      observed_automation=len(q["jobs"]),partial_usd=str(partial),elapsed_seconds=elapsed,
      reserved_non_aks_seconds=provision,reserved_aks_start_stop_seconds=initial,
      nominal_seconds=units,remaining_seconds_after_central=259200-elapsed-provision-initial-units,
      scenarios=responses)
def main():
    report=summarize(HERE/"evidence")
    packed=json.dumps(report,sort_keys=True,separators=(",",":")).encode()
    print("QUOTE_HASH",hashlib.sha256(packed).hexdigest())
    print("OBSERVED",report["partial_usd"],report["elapsed_seconds"],report["remaining_seconds_after_central"])
    for row in report["scenarios"]:
        print("QUOTE",*[row[k] for k in ("variant","buffer","days","no_nodes_usd","with_first_session_usd",
                                        "central_usd","stress_72h_usd","max_node_hours_under_75")])
    if "--json" in sys.argv:print(packed.decode())
if __name__=="__main__":main()
