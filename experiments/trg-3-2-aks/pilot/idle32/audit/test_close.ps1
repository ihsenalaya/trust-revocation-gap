# Local parser only. No cluster interaction.
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot 'CloseIdle.ps1')
$ok='verified withdrawal of named permissions; no namespace, journal, state or Secret removed'
foreach ($trial in 'C14','C15') {
    $msg="$trial retained inventory, no unpin, no native retirement, no verified removal of cgroup"
    $other=if ($trial -eq 'C14') {'C15'} else {'C14'}
    foreach ($lines in @(@($ok,$msg),@($msg,$ok),@('deployment.apps/webhook',$ok,$msg),@('deployment.apps/webhook',$msg,$ok))) {
        if ((Confirm-TrgIdleKeptLines -Trial $trial -Lines $lines) -cne $ok) {throw 'Expected proof missing'}
    }
    foreach ($lines in @(@($ok),@($msg),@($ok,$ok),@($msg,$msg),@($msg,$ok,'extra'),@('deployment.apps/controller',$msg,$ok),
                         @('deployment.apps/webhook','deployment.apps/webhook',$msg,$ok),@($msg.Replace($trial,$other),$ok),@($msg,($ok+'!')))) {
        $rejected=$false
        try {Confirm-TrgIdleKeptLines -Trial $trial -Lines $lines | Out-Null} catch {$rejected=$true}
        if (!$rejected) {throw 'Accepted invalid receipt'}
    }
}
Write-Output 'C14 and C15. Receipt orders accepted, scope and output controls enforced.'
