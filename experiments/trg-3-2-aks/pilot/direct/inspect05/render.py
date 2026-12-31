"""C05 retained pins after failed native retirement. No kernel changes."""
import argparse,hashlib,json,re,sys,tempfile,types
from pathlib import Path
HERE=Path(__file__).resolve().parent
OLD=HERE.parent/'inspect04'
sys.path.insert(0,str(HERE.parent))
sha=lambda x:hashlib.sha256(x).hexdigest()
def checked(path,h):
    b=path.read_bytes().replace(b'\r\n',b'\n')
    if sha(b)!=h:raise ValueError('source changed')
    return b.decode()
checked(HERE.parent/'close_c05.py','d6bd677e7acf6bf8353604bed500e3bd62438308eb899a0673fb2917699c0b0a')
import close_c05 as c

GATE="""            if kind=='gates':
                if names!=[pod]:raise ValueError('foreign gate')
                marker=os.stat(pod,dir_fd=fd,follow_symlinks=False)
                info['gate_uid']=pod
                info['marker_verified']=bool(stat.S_ISREG(marker.st_mode) and marker.st_uid==0
                    and stat.S_IMODE(marker.st_mode)==0o444 and marker.st_nlink==1 and marker.st_size==len(pod)+1)
            if kind=='state':"""
GUARD="""[[ $run == trg32-pilot-c-02 ]]
[[ $COPY_A_SHA256 =~ ^[0-9a-f]{64}$ && $COPY_A_SHA256 == "$COPY_B_SHA256" ]]
jq -e --arg r "$run" --arg h "$COPY_A_SHA256" '.run==$r and .stage=="captured" and .purpose=="withdraw-after-capture" and .archives_sha256==$h' closure.json >/dev/null
jq -e --arg r "$run" --arg h "$COPY_A_SHA256" '.run==$r and .scope=="private-capture-transport-only" and .capture_sha256==$h' transport.json >/dev/null
jq -e --arg r "$run" '.run==$r and .stage=="issued" and .exit==0' driver.json >/dev/null
jq -e --arg r "$run" '.run==$r and .stage=="activated" and .exit==0' status.json >/dev/null
prior=$(jq -er --arg r "$run" --slurpfile c settings.json --slurpfile i inventory.json --arg uid "$uid" '
 select(.scope==$r and .attempt=="trg32-pilot-c-05" and .retry_of=="trg32-pilot-c-04" and
 .prior_pins=="retained-not-certified" and .revision=="per-pod-program-pins-v1" and .agent==$c[0].images.agent and
 (.agent|endswith("@sha256:a42d525a9b6c846d1726a25d53accb77c3f6406204ab881566e1270d5f7a9ab2")) and
 .journal_uid==$i[0].journal_uid and .prior_pod!=$uid and .prior_pod!=null)|.prior_pod' retry.json)
[[ $prior =~ ^[0-9a-f-]{36}$ ]]
"""
def scripts():
    orig=checked(OLD/'render.py','6ddb1e879b97fc0d764f105e667be4aff881666cc4131124bd8d2472d420b173')
    parent=types.ModuleType('inventory04')
    parent.__file__=str(OLD/'render.py')
    exec(compile(orig,parent.__file__,'exec'),parent.__dict__)
    one=parent.once
    g=parent.GUARD
    g=GUARD+g[g.index('jq -e --arg r "$run" --arg uid "$uid"'):g.index('.init_statuses[0].state.running')]
    parent.GUARD=one(g,'.phase=="Pending"','.phase=="Running"')+""".init_statuses[0].state.terminated.exitCode==0 and .init_statuses[0].restartCount==0 and
 (.statuses|length)==1 and .statuses[0].state.running!=null and .statuses[0].started==true and
 .statuses[0].restartCount==0)' trg31-protected.json >/dev/null
"""
    data=parent.scripts()
    probe=checked(OLD/'inspect_pins.py','8d3bd3e04f3da5848e79e8a7f78bd5fdcf8b44515c67a4fe2a9e20418774dca3')
    prev=sha(probe.encode())
    names=['trg31_counts','trg31_egress','trg31_egress_prog','trg31_ingress','trg31_ingress_prog','trg31_lease']
    probe=probe.replace('C04 only','C05 only').replace('inventory-v1','inventory-v2')
    probe=one(probe,repr([names[i] for i in [0,1,3,5]]),repr(names))
    probe=one(probe,'if children != [pod]',"""prior=os.environ['PRIOR_UID']
        if not re.fullmatch(UID,prior) or prior==pod:raise ValueError('prior')
        parent['prior_uid']=prior
        parent['prior_unopened']=True
        if children != sorted([pod,prior])""")
    probe=one(probe,"            if kind=='state':",GATE)
    probe=one(probe,"gates['count']==0","gates['count']==1 and gates.get('marker_verified') and gates.get('gate_uid')==pod")
    probe=one(probe,"pins['count']==folder.get('count')==1","pins['count']==1 and folder.get('count')==2")
    probe=one(probe,"local.get('count')==4","local.get('count')==6")
    files={'inspect_pins.py':probe.encode()}
    for k in ('inspect.sh','access.sh'):
        s=data[k].decode().replace('inventory04','inventory05').replace('inventory-v1','inventory-v2')
        s=s.replace('read-only-inventory-after-sync-failure','after-native-retirement-refused').replace('C04 retained','C05 retained')
        s=one(s,prev,sha(files['inspect_pins.py']))
        s=one(s,'$hash == "$COPY_A_SHA256" && $hash == "$COPY_B_SHA256"','$hash == "$SNAP_A_SHA256" && $hash == "$SNAP_B_SHA256"')
        s=one(s,'jq -e --arg run "$run" \'.run==$run and .stage=="captured" and .purpose=="partial-failure-only"\' failure.json >/dev/null','')
        s=s.replace('retry:"trg32-pilot-c-04"','retry:"trg32-pilot-c-05"').replace('.retry=="trg32-pilot-c-04"', '.retry=="trg32-pilot-c-05"')
        if k=='inspect.sh':
            s=one(s,'--arg uid "$uid" --rawfile code','--arg uid "$uid" --arg prior "$prior" --rawfile code')
            s=one(s,'env:[{name:"TARGET_UID"','env:[{name:"PRIOR_UID",value:$prior},{name:"TARGET_UID"')
            s=one(s,'--arg hash "$hash"','--arg hash "$COPY_A_SHA256" --arg snap "$hash"')
            s=one(s,'archives_sha256:$hash','archives_sha256:$hash,snapshot_manifest_sha256:$snap')
        else:
            s=one(s,'--arg digest "$hash"','--arg digest "$COPY_A_SHA256" --arg snap "$hash" --arg prior "$prior"')
            s=one(s,'.archives_sha256==$digest','.archives_sha256==$digest and .snapshot_manifest_sha256==$snap')
            s=one(s,'.gates.count==0','.gates.count==1 and .probe.first.gates.marker_verified==true and .probe.first.gates.gate_uid==.pod')
            s=one(s,'.trg32.count==1','.trg32.count==2 and .probe.first.pins.trg32.prior_uid==$prior and .probe.first.pins.trg32.prior_unopened==true')
            s=one(s,'.trg32.pod.count==4','.trg32.pod.count==6')
            compact=lambda a:json.dumps(a,separators=(',',':'))
            s=one(s,compact([names[i] for i in [0,1,3,5]]),compact(names))
            s=one(s,'rv=$(jq -er --arg id "$puid" --arg uid "$uid"','rv=$(jq -er --arg id "$puid" --arg uid "$uid" --arg prior "$prior"')
            s=one(s,' .spec.containers[0].command==["python3"',' [.spec.containers[0].env[]|select(.name=="PRIOR_UID")|.value]==[$prior] and\n .spec.containers[0].command==["python3"')
            s=one(s,' k -n trg31-system logs "$run-inventory05"', ' k -n trg31-system logs "$run-inventory05"')
        files[k]=s.encode()
    return files

def prepare(o):
    d=o.directory.resolve(strict=True)
    ra=d/'reassembled'
    h,anchors,pod=c.private_inputs(d,ra,o.cluster_uid,o.copies)
    ev=ra/'close-c05'
    raw=c.read(ev/'snapshot.tar',350000)
    c.checked_digest(raw,o.snap)
    inputs=c.inspect(raw,anchors,h)
    env=dict(KUBE_SYSTEM_UID=o.cluster_uid,COPY_A_SHA256=h,COPY_B_SHA256=h,
             SNAP_A_SHA256=sha(inputs['SHA256SUMS']),SNAP_B_SHA256=sha(inputs['SHA256SUMS']))
    reg=c.load(inputs['settings.json'])['images']['agent'].split('/')[0]
    c.need(re.fullmatch(r'[a-z0-9]{5,50}\.azurecr\.io',reg),'registry')
    env['REGISTRY']=reg
    files=scripts()
    script=o.stage+'.sh'
    inputs.update({k:files[k] for k in (script,'inspect_pins.py')})
    receipt=ev/'inventory05.json'
    result=receipt if o.stage=='inspect' else ev/'access-kept05.txt'
    c.need(not (ev/'retire.json').exists() and not result.exists() and not result.is_symlink(),'already processed')
    if o.stage=='access':
        body=c.read(receipt,65000)
        env['INSPECT_A_SHA256']=env['INSPECT_B_SHA256']=c.checked_digest(body,o.inventory)
        value=c.load(body)
        c.need(value['archives_sha256']==h and value['snapshot_manifest_sha256']==env['SNAP_A_SHA256'] and
               value['pod']==pod and value['retry']=='trg32-pilot-c-05' and value['retirement']=='not-certified' and
               value['probe_sha256']==sha(files['inspect_pins.py']) and value['probe']['retained_inventory_verified'] is True,'inventory')
        inputs[receipt.name]=body
    folder=Path(tempfile.mkdtemp(dir=ev,prefix='input-inventory05-'+o.stage+'-'))
    paths=[]
    for name in sorted(inputs):
        path=folder/name
        c.save(path,inputs[name])
        paths.append(str(path))
    return dict(File=str(result),Files=paths,Command=' '.join(k+'='+v for k,v in env.items())+' bash '+script)

if __name__=='__main__':
    a=argparse.ArgumentParser()
    a.add_argument('--stage',choices=['inspect','access'],required=True)
    a.add_argument('--directory',type=Path,required=True)
    a.add_argument('--cluster-uid',required=True)
    for k in ('copies','snap','inventory'):a.add_argument('--'+k,nargs=2,required=k!='inventory')
    print(json.dumps(prepare(a.parse_args())))
