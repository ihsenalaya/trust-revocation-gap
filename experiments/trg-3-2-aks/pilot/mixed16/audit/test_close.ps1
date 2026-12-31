# Local parser only. No cluster interaction.
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot 'CloseMixed.ps1')
$ok='verified withdrawal of named permissions; no namespace, journal, state or Secret removed'
foreach ($trial in 'C16','C17') {
    $msg="$trial retained inventory, no unpin, no native retirement, no verified removal of cgroup"
    $other=if ($trial -eq 'C16') {'C17'} else {'C16'}
    foreach ($lines in @(@($ok,$msg),@($msg,$ok),@('deployment.apps/webhook',$ok,$msg),@('deployment.apps/webhook',$msg,$ok))) {
        if ((Confirm-TrgMixedKeptLines -Trial $trial -Lines $lines) -cne $ok) {throw 'Expected proof missing'}
    }
    foreach ($lines in @(@($ok),@($msg),@($ok,$ok),@($msg,$msg),@($msg,$ok,'extra'),@('deployment.apps/controller',$msg,$ok),
                         @('deployment.apps/webhook','deployment.apps/webhook',$msg,$ok),@($msg.Replace($trial,$other),$ok),@($msg,($ok+'!')))) {
        $rejected=$false
        try {Confirm-TrgMixedKeptLines -Trial $trial -Lines $lines | Out-Null} catch {$rejected=$true}
        if (!$rejected) {throw 'Accepted invalid receipt'}
    }
}
Write-Output 'C16 and C17. Receipt orders accepted, scope and output controls enforced.'
