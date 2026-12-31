"""No cluster. Local .NET transport stub with a complete synthetic bootstrap failure."""
import base64,io,json,subprocess,sys,tarfile,tempfile,uuid
from pathlib import Path
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import arm,read_live,retirement as M
from plan import pack,sha

def uid():return str(uuid.uuid4())

def write_fixture(root,phase):
    d=root/phase
    d.mkdir()
    doc=arm.project("nv32h-01-1",["aks-node0","aks-node1"],"example.azurecr.io",read_live.IMAGE,phase,"test-local")
    run=doc["run"]
    state=dict(cluster=uid(),namespace=uid(),journal_namespace=uid(),scope=True,
            node=uid(),boot=uid(),stage="setup",exit=3)
    cm=dict(kind="ConfigMap",name=run,ns=doc["sys"],uid=uid(),rv="11")
    files={"status.json":pack(state),"render.json":pack(doc),"created.jsonl":pack(cm)+b"\n"}
    files["SHA256SUMS"]="".join(sha(b)+"  ./"+k+"\n" for k,b in files.items()).encode()
    b=io.BytesIO()
    with tarfile.open(fileobj=b,mode="w") as tar:
        for name,data in files.items():
            entry=tarfile.TarInfo(run+"/"+name)
            entry.size=len(data)
            tar.addfile(entry,io.BytesIO(data))
    raw=b.getvalue()
    one=base64.b64encode(raw).decode("ascii")
    dual=dict(sha256=sha(raw),left=one,right=one,run=run)
    ticket=M.prepare(dual)
    journal=dict(name=run,uid=cm["uid"],namespace=cm["ns"],rv=cm["rv"],labels={"trg32.io/link":run},
                 data={"bootstrap":"trg32/v1"})
    snapshot={k:ticket[k] for k in ("raw_sha256","manifest_sha256","run","phase","cluster","namespace","journal_namespace","scope")}
    snapshot["journal"]=journal
    seal=dict(archive_name=run+"-seal-"+cm["uid"],archive_uid=uid(),archive_rv="1",snapshot=pack(snapshot).decode())
    for name,obj in (("case",doc),("dual",dual),("fake",seal),("uids",[state["cluster"],uid(),state["journal_namespace"],state["namespace"]])):
        (d/(name+".json")).write_bytes(pack(obj)+b"\n")

if __name__=="__main__":
    with tempfile.TemporaryDirectory(dir=HERE) as t:
        for name in ("qualification","comparison"):write_fixture(Path(t),name)
        script=r'''
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
. "$root/retire.ps1"
function Invoke-TrgKubectl([string]$cmd,[string[]]$attached){
    if($attached.Count -ne 2 -or [IO.Path]::GetFileName($attached[1]) -cne "ticket.json" -or
       $cmd -notmatch 'sha256sum --quiet -c -' -or $cmd -notmatch 'BOOT_ID=' -or $cmd -notmatch 'NODE_UID='){throw "transport"}
    if($cmd -match "bash preserve.sh ticket.json"){
        return "sealed"+[Environment]::NewLine+"PRIVATE_JOURNAL_B64 "+[Convert]::ToBase64String([IO.File]::ReadAllBytes("$runDir/fake.json"))+[Environment]::NewLine
    }
    if($cmd -match "bash release.sh ticket.json" -and $phase -eq "qualification"){
        return 'Released old journal name, immutable archive preserved'
    }
    throw "forbidden"
}
foreach($phase in @("qualification","comparison")){
    $runDir=Join-Path $privateDir $phase
    $u=Get-Content -Raw -LiteralPath "$runDir/uids.json"|ConvertFrom-Json
    $argsNV=@{Path=$runDir;Python=$py;Uids=$u}
    $r=Invoke-TrgNvPreserve @argsNV
    if(!$r.HasJournal -or $r.Released -or $r.Phase -cne $phase){throw "preserve"}
    $a=[IO.File]::ReadAllBytes($r.JournalPath)
    $b=[IO.File]::ReadAllBytes("$runDir/fake.json")
    $v=Test-TrgNvJournal @argsNV -Left $a -Right $b
    if(!$v.verified -or $v.sha256 -cne $r.SHA256){throw "checksum"}
    $bad=$b.Clone()
    $bad[0]=0
    $blocked=$false
    try { $null=Invoke-TrgNvRelease @argsNV -Left $bad -Right $a }catch{$blocked=$true}
    if(!$blocked){throw "accepted bad bytes"}
    if($phase -eq "qualification"){
        $result=Invoke-TrgNvRelease @argsNV -Left $a -Right $b
        if(!$result.Released){throw "release"}
    }else{
        $blocked=$false
        try { $null=Invoke-TrgNvRelease @argsNV -Left $a -Right $b }catch{$blocked=$true}
        if(!$blocked){throw "accepted nominal"}
    }
}
Write-Output "PS offline private checks passed"
'''
        def quote(value):return "'"+str(value).replace("'","''")+"'"
        pre=f"$root={quote(HERE)};$privateDir={quote(t)};$py={quote(sys.executable)}\n"
        raise SystemExit(subprocess.run(["pwsh","-NoProfile","-NonInteractive","-Command",pre+script]).returncode)
