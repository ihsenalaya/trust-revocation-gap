"""Local-only C05 handoff test. A fake PowerShell transport never calls kubectl."""
import base64
import io
import json
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import uuid
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import close_c05 as c
import parts

def data(obj):
    return json.dumps(obj,separators=(',',':')).encode()+b'\n'

def tar(entries,mode):
    entries['SHA256SUMS']=b''.join((c.sha(v)+'  ./'+k+'\n').encode() for k,v in sorted(entries.items()))
    b=io.BytesIO()
    with tarfile.open(fileobj=b,mode=mode) as t:
        for k,v in entries.items():
            n=tarfile.TarInfo('./'+k)
            n.size=len(v)
            t.addfile(n,io.BytesIO(v))
    return b.getvalue()

def setup(d):
    uid=lambda:str(uuid.uuid4())
    target,agent,cluster,scope,admin,ata=map(lambda _:uid(),range(6))
    run=c.RUN
    image='example.invalid/test@sha256:'+'5'*64
    cfg=dict(backend='C',action='quarantine',placement='intra',run=run,nodes=['n'],images=dict(agent=image))
    inv=dict(cluster_uid=cluster,journal_uid=scope,assessment_uid=ata,run=run,nodes=['n'])
    retry=dict(agency='synthetic',attempt='trg32-pilot-c-05',retry_of='trg32-pilot-c-04',scope=run,
               agent=image,prior_pins='retained-not-certified',journal_uid=scope,prior_pod=uid())
    cap={k:b'{}\n' for k in c.FILES}
    cap.update({'settings.json':data(cfg),'inventory.json':data(inv),'target.json':data(dict(metadata=dict(uid=target))),
        'agent.json':data(dict(metadata=dict(uid=agent))),'journal.json':data(dict(metadata=dict(uid=scope))),
        'guard.json':data(dict(uid=admin,rv='17')),'status.json':data(dict(run=run,stage='activated',exit=0)),
        'driver.json':data(dict(run=run,stage='issued',exit=0)),
        'agent-created.jsonl':b''.join(data(dict(name=run+'-'+name,uid=u,target_uid=target))
                                     for name,u in (('agent',agent),('retire',uid())))})
    arc=tar(cap,'w:gz')
    copy=c.sha(arc)
    for k in ('settings.json','inventory.json'):(d/k).write_bytes(cap[k])
    (d/'retry.json').write_bytes(data(retry))
    (d/'0.b64').write_bytes(base64.b64encode(arc))
    (d/'parts.jsonl').write_bytes(data(dict(kind='trg32-private-tgz',name=run+'-archive-0',namespace='trg31-system',
                                           uid=uid(),sha256=copy,index=0,parts=1)))
    ra=d/'reassembled'
    parts.process(d,ra)
    for k in ('close.sh','close-snapshot.sh'):
        text=(HERE/k).read_text().replace('.attempt=="trg32-pilot-c-04" and .retry_of=="trg32-pilot-c-03"',
         '.attempt=="trg32-pilot-c-05" and .retry_of=="trg32-pilot-c-04" and .prior_pins=="retained-not-certified"')
        (d/k).write_bytes(text.replace('C04','C05').encode())
    snap={k:b'{}\n' for k in c.SNAP}
    snap.update({k:cap[k] for k in c.BOUND})
    snap['retry.json']=data(retry)
    snap['transport.json']=(ra/'transport.json').read_bytes()
    snap['journal.json']=cap['journal.json']
    snap['assessment.json']=data(dict(metadata=dict(uid=ata)))
    snap['validatingwebhookconfigurations.admissionregistration.k8s.io.json']=data(dict(metadata=dict(uid=admin,resourceVersion='17')))
    snap['closure.json']=data(dict(run=run,stage='captured',purpose='withdraw-after-capture',archives_sha256=copy))
    raw=tar(snap,'w:')
    (d/'fixture.b64').write_bytes(base64.b64encode(raw))
    ret=data(dict(run=run,pod=target,archives_sha256=copy,retire_exit=0))
    (d/'fixture.json').write_bytes(ret)
    return cluster,copy,c.sha(raw),c.sha(ret)

SCRIPT=r'''
param($Root,$Dir,$Cluster,$Copy,$Snap,$Retire)
$ErrorActionPreference='Stop'
. "$Root/pilot/direct/Close-C05.ps1"
$script:Phases=0
function Invoke-TrgKubectl {
    param([string]$Command,[string[]]$Files)
    $script:Phases++
    foreach ($item in $Files) {if (-not [IO.File]::Exists($item)) {throw 'member'}}
    if ($Command.EndsWith('bash close-snapshot.sh') -and $Files.Count -eq 9) {
        return [IO.File]::ReadAllText("$Dir/fixture.b64")
    }
    $manifest=@($Files | Where-Object { $_.EndsWith('SHA256SUMS') })
    $sum=(Get-FileHash -LiteralPath $manifest[0]).Hash.ToLowerInvariant()
    if (-not ($Command.Contains("SNAP_A_SHA256=$sum") -and $Command.Contains("SNAP_B_SHA256=$sum"))) {throw 'inner checksum'}
    if ($Command.EndsWith('bash close.sh quiesce') -and $Files.Count -eq 20) {
        return "deployment.apps/target"+[char]10+[IO.File]::ReadAllText("$Dir/fixture.json")
    }
    if ($Command.EndsWith('bash close.sh access') -and $Files.Count -eq 21) {
        return 'verified withdrawal of named permissions; no namespace, journal, state or Secret removed'
    }
    throw "unexpected transport length $($Files.Count)"
}
$argsC=@{Directory=$Dir;ClusterUID=$Cluster;Root32=$Root;CopyA=$Copy;CopyB=$Copy}
$got=Invoke-TrgC05Close @argsC -Stage Snapshot
if ($got.SHA256 -cne $Snap) {throw 'snapshot'}
$blocked=$false
try {Invoke-TrgC05Close @argsC -Stage Quiesce -SnapA $Snap -SnapB ('0'*64)} catch {$blocked=$true}
if (-not $blocked -or $script:Phases -ne 1) {throw 'conflicting backup accepted'}
$argsC.SnapA=$Snap
$argsC.SnapB=$Snap
$got=Invoke-TrgC05Close @argsC -Stage Quiesce
if ($got.SHA256 -cne $Retire) {throw 'retirement'}
$blocked=$false
try {Invoke-TrgC05Close @argsC -Stage Access -RetireA $Retire -RetireB ('1'*64)} catch {$blocked=$true}
if (-not $blocked -or $script:Phases -ne 2) {throw 'conflicting ticket accepted'}
$got=Invoke-TrgC05Close @argsC -Stage Access -RetireA $Retire -RetireB $Retire
if ($got.Stage -ne 'access' -or $script:Phases -ne 3) {throw 'access'}
'PowerShell synthetic snapshot, backup gates, native receipt and scoped access flow OK'
'''

if __name__=='__main__':
    with tempfile.TemporaryDirectory() as td:
        d=Path(td)
        params=setup(d)
        (d/'test.ps1').write_text(SCRIPT)
        subprocess.run(['pwsh','-NoProfile','-NonInteractive','-File',str(d/'test.ps1'),
                        str(HERE.parents[1]),str(d),*params],check=True)
