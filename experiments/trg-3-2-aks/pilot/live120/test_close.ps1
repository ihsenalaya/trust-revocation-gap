# Pure parser tests, no target and no remote transport.
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot 'CloseLive.ps1')
$ok='verified withdrawal of named permissions; no namespace, journal, state or Secret removed'
foreach ($trial in 'C11','C12') {
    $msg="$trial retained inventory, no unpin, no native retirement, no verified removal of cgroup"
    $other=if ($trial -eq 'C11') {'C12'} else {'C11'}
    foreach ($lines in @(@($ok,$msg),@($msg,$ok),@('deployment.apps/webhook',$ok,$msg),@('deployment.apps/webhook',$msg,$ok))) {
        if ((Confirm-TrgKeptLines -Trial $trial -Lines $lines) -cne $ok) {throw 'Expected proof missing'}
    }
    foreach ($lines in @(@($ok),@($msg),@($msg,$msg),@($ok,$ok),@($msg,$ok,'extra'),@('deployment.apps/controller',$msg,$ok),@('deployment.apps/webhook','deployment.apps/webhook',$msg,$ok),
                         @($msg.Replace($trial,$other),$ok),@($msg,($ok+'!')))) {
        $rejected=$false
        try {Confirm-TrgKeptLines -Trial $trial -Lines $lines | Out-Null} catch {$rejected=$true}
        if (!$rejected) {throw 'Accepted invalid receipt'}
    }
}
Write-Output 'Both scopes and both output orders verified'
