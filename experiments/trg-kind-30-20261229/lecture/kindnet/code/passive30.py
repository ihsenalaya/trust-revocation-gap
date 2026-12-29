"""Lectures supplémentaires P14. Appel exclusif depuis Trial.measure, après armement."""
import http.client
import json
import re
import time
from urllib.parse import urlencode
from . import p14_observe as o

def watch_status(trial,monitor):
    # Le dernier GET TRUSTED fournit l'ancre de RV. Un 410 ne déclenche jamais de réinitialisation.
    anchor=trial.statuses[-1]
    result=anchor['result']
    if result['trust']!='TRUSTED' or not result['rv'] or result['uid']!=trial.uid:
        raise ValueError('watch anchor')
    rv=result['rv']
    for seq in range(90):
        if monitor.stop.is_set():return
        conn=http.client.HTTPConnection('127.0.0.1',monitor.port,timeout=4)
        part=dict(probe='status_watch',part=seq,anchor=anchor['event'],rv=rv,seen=[],complete=False,
                  code=None,error=None,**o.start())
        try:
            q=urlencode(dict(watch='true',resourceVersion=rv,timeoutSeconds=2,
                             fieldSelector='metadata.name='+result_name()))
            conn.request('GET',trial.atas+'?'+q)
            response=conn.getresponse()
            part['code']=response.status
            if response.status!=200:raise ValueError('watch code')
            while True:
                data=response.readline(2**20)
                if not data:
                    if time.monotonic_ns()-part['start_ns']<1_500_000_000:raise ValueError('short watch')
                    break
                msg=json.loads(data)
                if msg['type']!='MODIFIED':raise ValueError('watch type')
                obj=msg['object']
                m=obj['metadata']
                if not (m['uid']==trial.uid and m['name']==result_name() and m['namespace']==trial.ns
                        and m['resourceVersion'] and m['generation']==1 and not m.get('deletionTimestamp')):
                    raise ValueError('watch identity')
                rv=m['resourceVersion']
                state=obj['status']
                part['seen'].append(dict(uid=m['uid'],rv=rv,trust=state.get('trustState'),
                    action=state.get('currentEnforcementAction'),**o.start()))
                if state.get('trustState')=='REVOKED':
                    part['complete']=True
                    return
            part['complete']=True
        except (ValueError,OSError,KeyError,http.client.HTTPException) as exc:
            part['error']=type(exc).__name__
            return
        finally:
            o.finish(part)
            conn.close()
            trial.emit(part)

def result_name():
    return 'p14-work'

def service(trial,monitor):
    """Témoins uniquement. Preuve = HTTP 200 ET contenu égal à l'UID du Pod attendu."""
    known={}
    positive={x['uid']:0 for x in monitor.baseline}
    while not monitor.stop.is_set():
        with monitor.lock:
            latest=monitor.rows['api',o.HOST][-1]
            for obj in latest.get('items') or []:
                if obj.get('running') and obj.get('scoped'):
                    pod=obj['pod']
                    if not re.fullmatch(r'p14-work-[a-z0-9-]+',pod):raise ValueError('unexpected name')
                    if known.setdefault(pod,obj['uid'])!=obj['uid']:raise ValueError('reused name')
        for pod,uid in known.items():
            if monitor.stop.is_set():return
            conn=http.client.HTTPConnection('127.0.0.1',monitor.port,timeout=.4)
            r=dict(probe='http_uid',uid=uid,pod=pod,code=None,error=None,match=False,**o.start())
            try:
                conn.request('GET',trial.core+'/pods/'+pod+':8088/proxy/uid')
                reply=conn.getresponse()
                r['code']=reply.status
                if reply.status==200:r['match']=reply.read(128)==uid.encode('ascii')
                if r['match'] and uid in positive:
                    positive[uid]+=1
                    if min(positive.values())>=3:monitor.http_ready.set()
            except (OSError,http.client.HTTPException) as exc:r['error']=type(exc).__name__
            finally:
                o.finish(r)
                conn.close()
                trial.emit(r)
        monitor.stop.wait(.5)
