"""Offline checks. No captures, live credentials or remote calls."""
import copy,json,sys,subprocess,unittest
from pathlib import Path
from unittest.mock import patch
ROOT=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT))
import close_idle as q
import replay_idle as r
import basis16 as base
b=base.bound

class TestScope(unittest.TestCase):
    def test_scopes(self):
        for n in (16,17):
            active=r.rendered(n,b.loader()).reader(n,None,{})
            self.assertEqual(active.signed.RUN,b.tag(n))
            self.assertEqual(active.expected_run,b.tag(n))
            self.assertEqual(active.signed.RUN,b.signed(n).RUN)
            self.assertEqual(active.signed.RUN,active.v.resource.__globals__['RUN'])
        for n in (9,12,13,14,15,18,"16",False):
            with self.assertRaises((ValueError,TypeError)):b.tag(n)

    @staticmethod
    def rendered(n):
        m=q.module(n)
        a=q.helper(n,b.loader())
        basis={"deployments":[{"name":key,"uid":str(k+1)*36} for k,key in enumerate(q.targets(n))]}
        images="regxx.azurecr.io/trg/mock@sha256:"+"0"*64
        req={"prior_pods":["a","b","c","d","e"],"prior_pod":"e"}
        with patch.object(q.adapter,"read",return_value=basis):
            files=q.retained(m,n,a,images,req,ROOT)
            for bad in (dict(req,prior_pods=["e","e"]),dict(req,prior_pod="missing")):
                with unittest.TestCase().assertRaises(ValueError):q.retained(m,n,a,images,bad,ROOT)
        for k in ("close-snapshot.sh","close.sh","retire.sh"):
            files[k]=a.native(ROOT,k,b.tag(n))
        return files

    def test_shell(self):
        for n in (16,17):
            files=self.rendered(n)
            self.assertIn(b.sha(files["retire.sh"]),files["close.sh"].decode())
            for key,body in files.items():
                if key.endswith(".sh"):subprocess.run(["bash","-n"],input=body,check=True)
            inspect=files["inspect.sh"].decode()
            access=files["access.sh"].decode()
            self.assertIn('path:("/var/lib/trg32/"+$run)',inspect)
            self.assertIn('path:("/sys/fs/bpf/"+$run)',inspect)
            self.assertIn('path:("/run/"+$run)',inspect)
            self.assertIn(' .probe.cgroup_removed=="unknown" and .probe.links_detached=="unknown"',access)
            for key in ("access.sh","close.sh"):
                text=files[key].decode()
                self.assertEqual(text.count("/trg-agent clear-permit"),1)
                self.assertIn('.spec.serviceAccountName=="retire"',text)
                self.assertIn('trg32-permit-cleared:$run',text)
                self.assertIn('(.items|length)==0',text)
            self.assertIn("inventory"+str(n)+".json",access)
            self.assertIn("C"+str(n)+" retained inventory",access)
            self.assertIn(b.sha(files["inspect_pins.py"]),inspect)
            self.assertIn("trg32-pilot-c-02",inspect)
        subprocess.run(["bash","-n",str(ROOT/"restore.sh")],check=True)

    def test_stopped_peers(self):
        for n in (16,17):
            files=self.rendered(n)
            for key in ("access.sh","inspect.sh"):
                s=files[key].decode()
                start=s.index(' as $past |')
                s=s[s.rindex("\n",0,start)+1:s.index(' [.[]|select(.kind=="ReplicaSet" and .owner[0].uid==$i[0].workload_uid)]',start)]
                cmd=['jq','-e','--argjson','i','[{"workload_uid":"active"}]',s+'true']
                def accepted(rows):
                    t=subprocess.run(cmd,input=json.dumps(rows).encode(),capture_output=True)
                    self.assertIn(t.returncode,(0,1,4),t.stderr)
                    return t.returncode==0
                peers=[]
                for k,(name,owner) in enumerate(q.targets(n).items()):
                    uid=str(k+1)*36
                    peers.extend([dict(kind="Deployment",name=name,uid=uid,replicas=0,labels={"trg32.io/pilot":owner}),
                        dict(kind="ReplicaSet",ready=0,replicas=0,owner=[dict(controller=True,kind="Deployment",name=name,uid=uid)])])
                self.assertTrue(accepted(peers))
                self.assertFalse(accepted(peers[1:]))
                self.assertFalse(accepted(peers+[peers[0]]))
                for i,x in enumerate(peers):
                    for key2,val in (('replicas',1),('ready',1),('deleted','now')):
                        alt=copy.deepcopy(peers);alt[i][key2]=val
                        self.assertFalse(accepted(alt))
                    alt=copy.deepcopy(peers)
                    if i%2:alt[i]['owner'][0]['uid']='foreign'
                    else:alt[i]['uid']='foreign'
                    self.assertFalse(accepted(alt))

    def test_separate_application(self):
        def event(seq,kind,**extra):
            msg=dict(src='client',dst='target',mode='new',seq=0)
            return dict(seq=seq,kind=kind,data=dict(message=msg,**extra))
        logs=dict(client=[event(2,"attempt"),event(4,"app_issue",op={'s':9}),
                      event(5,"sent"),event(7,"result",stage="response")],
                  target=[event(8,"received"),event(10,"app_result",op={'s':9}),event(11,"responded")])
        copy0=copy.deepcopy(logs)
        clean,counts=r.streams(logs)
        self.assertEqual(copy0,logs)
        self.assertEqual(counts,{"app_issue":1,"app_result":1})
        self.assertEqual([x['seq'] for x in clean['target']],[8,11])
        self.assertEqual([x['seq'] for x in clean['client']],[2,5,7])
        for key in ("client","target"):
            for cause in ("missing","duplicate","other_token","reordered","witness"):
                bad=copy.deepcopy(logs)
                msg=bad[key][1]
                if cause=="missing":bad[key].pop(1)
                if cause=="duplicate":bad[key].append(msg)
                if cause=="other_token":msg["data"]["op"]={"s":8}
                if cause=="reordered":msg["seq"]=1
                if cause=="witness":msg["data"]["message"]["dst"]="witness"
                with self.assertRaises((ValueError,KeyError)):r.streams(bad)

    def test_runtime_identity(self):
        images={role:("regxx.azurecr.io/trg/mock@sha256:"+str(i)*64)
            for i,role in enumerate(("controller","source","agent","observer","webhook"))}
        images["probe"]="regxx.azurecr.io/trg/d32-probes@"+b.DIGEST
        plan=dict(duration_s=216,peers={},image=images["probe"],run=b.tag(16))
        documents={}
        config=dict(run=plan["run"],images=images)
        inventory=dict(run=plan["run"],nodes=["node0","node1"])
        for i,role in enumerate(("controller","source","agent","observer","webhook","target","witness","client")):
            ns="controls" if role in ("client","witness") else "protected" if role=="target" else "system"
            md=dict(uid=str(i),name="pod"+str(i),namespace="trg31-"+ns)
            if role in ("target","witness","client"):
                plan["peers"][role]=dict(uid=md["uid"],name=md["name"],ip=str(i),node="node0")
            image=images.get(role,images["probe"])
            live=dict(name=role,containerID="containerd://"+str(i)*64,imageID=image,restartCount=0,
                      ready=True,state=dict(running={}))
            documents[role]=dict(metadata=md,spec=dict(nodeName="node0",containers=[dict(image=image,name=role)]),
              status=dict(containerStatuses=[live],phase="Running",podIP=str(i)))
        run=lambda docs:r.runtime(16,config,inventory,plan,docs.__getitem__)
        self.assertEqual(run(documents),8)
        for k in documents:
            for field,value in (("ready",False),("restartCount",1),("imageID","wrong")):
                alt=copy.deepcopy(documents)
                alt[k]["status"]["containerStatuses"][0][field]=value
                with self.assertRaises(ValueError):run(alt)
        for k,v in (("uid","0"),("namespace","trg31-controls"),("deletionTimestamp","now")):
            alt=copy.deepcopy(documents)
            alt["target"]["metadata"][k]=v
            with self.assertRaises(ValueError):run(alt)
        alt=copy.deepcopy(documents)
        alt["client"]["status"]["containerStatuses"][0]["containerID"]="containerd://"+"0"*64
        with self.assertRaises(ValueError):run(alt)

    def test_late(self):
        t=lambda x:dict(lo=x,hi=x+1)
        logs=dict(client=[],target=[])
        step=250000000
        def put(role,k,**kw):
            logs[role].append(dict(kind=k,data=dict(message=msg,**kw)))
        for seq in range(864):
            msg=dict(seq=seq,mode="persistent",src="client",dst="target")
            now=seq*step
            put('client','attempt',begin=t(now))
            put('client','sent',when=t(now+100),after=t(now+110))
            put('client','result',when=t(now+180000001),outcome='timeout')
            if seq in (11,12,13,31):
                recv={11:21*step,12:19*step,13:20*step,31:32*step}[seq]
                put("target","received",when=t(recv))
                if seq==11:
                    put("target","responded",when=t(recv+10))
                    put("client","reply",when=t(recv+100))
        epochs=[dict(active_lo_ns=i*step-2,active_hi_ns=i*step+2) for i in (10,20,30)]
        check=lambda:r.late(logs,"client","target","persistent",epochs)
        x=check()
        self.assertEqual(x["delayed_sequences"],[11])
        for k in ("received_under_denial","received_after_reopening","uncertain_receipt_boundary",
                  "reply_definitely_after_180ms","sent_during_final_denial_and_received",
                  "sent_echo_after_reopening","reply_after_reopening"):
            self.assertEqual(x[k],1,k)
        self.assertEqual(x["response_failed_before_arrival"],4)
        logs["client"].append(logs["client"][-1])
        with self.assertRaises(ValueError):check()
        logs["client"]=logs["client"][:-4]
        with self.assertRaises(ValueError):check()

if __name__=="__main__":unittest.main()
