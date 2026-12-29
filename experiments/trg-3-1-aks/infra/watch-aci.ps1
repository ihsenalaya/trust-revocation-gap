param([ValidatePattern('^aci-trg31-[a-z0-9-]{2,28}$')][string]$Job)
. "$PSScriptRoot/control.ps1"
Assert-LabGroup
$wf="$root/providers/Microsoft.Logic/workflows/stop-$Job"
$cid="$root/providers/Microsoft.ContainerInstance/containerGroups/$Job"
$existing=(Invoke-LabArm GET "$root/resources" 2021-04-01).value
if($existing.id -contains $cid -or $existing.id -contains $wf){throw "Duplicate run"}
$now=[DateTime]::UtcNow
$utc=$now.AddMinutes(22).ToString('yyyy-MM-ddTHH:mm:ssZ')
$uri="https://management.azure.com$cid"
function New-TrgRequest([string]$method,[string]$target){
 @{type='Http';operationOptions='DisableAsyncPattern';inputs=@{method=$method;uri=$target;authentication=@{type='ManagedServiceIdentity';audience='https://management.azure.com/'};retryPolicy=@{type='fixed';interval='PT15S';count=3}}}
}
$stop=New-TrgRequest POST "$uri/stop?api-version=2023-05-01"
$get=New-TrgRequest GET "$($uri)?api-version=2023-05-01"
$verify=New-TrgRequest GET "$($uri)?api-version=2023-05-01"
$verify.runAfter=@{Wait=@('Succeeded')}
$condition="@and(equals(body('ReadTarget')?['tags']?['campaign'],'$campaign'),equals(toLower(body('ReadTarget')?['id']),toLower('$cid')),not(contains(createArray('Succeeded','Failed','Stopped','Terminated'),coalesce(body('ReadTarget')?['properties']?['instanceView']?['state'],'Unknown'))))"
$definition=@{
 '$schema'='https://schema.management.azure.com/providers/Microsoft.Logic/schemas/2016-06-01/workflowdefinition.json#';contentVersion='1.0.0.0'
 triggers=@{Interval=@{type='Recurrence';recurrence=@{frequency='Minute';interval=5;startTime=$utc};runtimeConfiguration=@{concurrency=@{runs=1}}}}
 actions=@{ReadTarget=$get;IfActive=@{type='If';expression=$condition;runAfter=@{ReadTarget=@('Succeeded')};actions=@{
  StopTarget=$stop
  Wait=@{type='Wait';inputs=@{interval=@{count=30;unit='Second'}};runAfter=@{StopTarget=@('Succeeded')}}
  Verify=$verify
  Confirm=@{type='If';runAfter=@{Verify=@('Succeeded')};expression="@not(contains(createArray('Succeeded','Failed','Stopped','Terminated'),coalesce(body('Verify')?['properties']?['instanceView']?['state'],'Unknown')))";actions=@{Alert=@{type='Terminate';inputs=@{runStatus='Failed';runError=@{code='STOP_UNCONFIRMED';message='Investigate ACI shutdown'}}}}}
 }}}
}
$body=@{location=$region;tags=($tags+@{hardStop=$utc});identity=@{type='SystemAssigned'};properties=@{state='Enabled';definition=$definition}}
$w=Invoke-LabArm PUT $wf 2019-05-01 $body
if(!$w.identity.principalId -or $w.properties.state -ne 'Enabled'){throw 'Watchdog unavailable'}
$role=New-TrgRole 'stop-checks' @('Microsoft.ContainerInstance/containerGroups/read','Microsoft.ContainerInstance/containerGroups/stop/action') @()
Grant-TrgRole $root $w.identity.principalId $role ServicePrincipal
"Watchdog enabled $utc"
