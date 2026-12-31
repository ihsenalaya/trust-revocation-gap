"""Synthetic Linux-local metadata checks. No cloud, host tree or Kubernetes commands."""
import copy,json,os,shutil,subprocess,sys,tempfile,unittest,uuid
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
import render,inspect_pins as I

def uid():return str(uuid.uuid4())

def shape(subject):
    d=dict(secure=True,ro=True)
    leaf=dict(secure=True,count=4,entries=I.NAMES,inventory_sha256="b"*64)
    folder=dict(secure=True,count=1,pod_uid=subject,pod=leaf)
    return dict(pins=dict(d,count=1,trg32=folder,fs="bpf"),
                gates=dict(d,count=0),state=dict(d,count=1,durable_candidate=True))

class Inventory(unittest.TestCase):
    def test_exact(self):
        pod=uid()
        a=shape(pod)
        self.assertTrue(I.retained(a,a,pod))
        self.assertFalse(I.retained(a,a,uid()))
        for key in ["pins","state","gates"]:
            b=copy.deepcopy(a)
            b[key]["ro"]=False
            self.assertFalse(I.retained(a,b,pod))
            self.assertFalse(I.retained(b,b,pod))
        b=copy.deepcopy(a)
        b['pins']['trg32']['pod']['count']=5
        self.assertFalse(I.retained(b,b,pod))

    def test_identity(self):
        with tempfile.TemporaryDirectory() as temp:
            path=Path(temp)
            subject=uid()
            linked=path/"trg32"
            linked.symlink_to(path)
            fd=os.open(path,I.FLAGS)
            try:
                self.assertRaises(OSError,I.leaf,fd,subject)
                self.assertRaises(ValueError,I.leaf,fd,"..")
            finally:os.close(fd)

    def test_scripts(self):
        files=render.scripts()
        src=files['inspect.sh'].decode()
        self.assertNotIn('kubectl delete',src)
        self.assertNotIn('SYS_ADMIN',src)
        self.assertNotIn('DirectoryOrCreate"',src)
        self.assertIn('capabilities:{drop:["ALL"]}',src)
        self.assertIn('readOnly:true',src)
        self.assertIn('automountServiceAccountToken:false',src)
        self.assertNotIn('k delete --raw',src)
        self.assertNotIn('sys exec',src)
        access=files['access.sh'].decode()
        self.assertIn('preconditions:{uid:$uid,resourceVersion:$rv}',access)
        self.assertNotIn('sys exec',access)
        self.assertNotIn('retire.sh',access)
        self.assertNotIn('delete namespace',access)
        self.assertLess(access.index('INSPECT_A_SHA256'),access.index('pod retire\n'))
        self.assertLess(access.index('retained_inventory_verified==true'),access.index('pod retire\n'))
        for code in (src,access):
            subprocess.run(['bash','-n'],input=code.encode(),check=True)

    @unittest.skipUnless(shutil.which('jq'),'jq required')
    def test_access_filter(self):
        a=render.scripts()['access.sh'].decode()
        filt=a.split(" --slurpfile i \"$inv\" --slurpfile a agent-created.jsonl '\n select(.run==$run and .archives_sha256",1)[1]
        filt="select(.run==$run and .archives_sha256"+filt.split("' inventory04.json)",1)[0]
        run="trg32-pilot-c-02"
        pod=uid()
        agent=uid()
        holder=uid()
        boot=uid()
        audit=uid()
        probe=dict(version="trg32-readonly-inventory-v1",boot_verified=True,empty_verified=False,
            retained_inventory_verified=True,cgroup_removed="unknown",links_detached="unknown",
            programs_verified=False,pins_removed=False,first=shape(pod),second=shape(pod))
        hold=dict(uid=holder,read_only_cgroup_spec=True,host_path_bound_to_target=True)
        record=dict(probe=probe,run=run,pod=pod,audit_uid=audit,retry="trg32-pilot-c-04",retry_sha256="r",
            hold=hold,archives_sha256='h',probe_sha256='pin',image='img',boot=boot,
            retirement="not-certified",purpose="read-only-inventory-after-sync-failure")
        args=["jq","-er","--arg","run",run,"--arg","holder",holder,"--arg","agent_uid",agent,
              "--arg","digest","h","--arg","src","pin","--arg","retry_hash","r","--arg","img","img",
              "--argjson","i",json.dumps([dict(boots=[boot])]),
              "--argjson","a",json.dumps([dict(name=run+"-agent",uid=agent,target_uid=pod),
                                         dict(name=run+"-retire",uid=holder,target_uid=pod)]),filt]
        def accepts(obj):
            out=subprocess.run(args,input=json.dumps(obj).encode(),capture_output=True)
            return out.returncode==0 and out.stdout.decode().strip()==audit
        self.assertTrue(accepts(record))
        for key,value in (('links_detached',True),('pins_removed',True),('programs_verified',True),
                          ('cgroup_removed',True),('retained_inventory_verified',False),
                          ('empty_verified',True),('boot_verified',False),('second',shape(uid()))):
            self.assertFalse(accepts(dict(record,probe=dict(probe,**{key:value}))))
        for row in (dict(record,pod=uid()),dict(record,hold=dict(hold,uid=uid())),dict(record,retry_sha256="other")):
            self.assertFalse(accepts(row))

if __name__=="__main__":unittest.main()
