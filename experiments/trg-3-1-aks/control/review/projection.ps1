function Get-TrgAutos {
 $url="$root/providers/Microsoft.Automation/automationAccounts/aa-trg31-archive-19d3b7b/jobs"
 $j=Invoke-LabArm GET $url 2024-10-23
 if ($j.nextLink){throw 'partial activities'}
 @($j.value|ForEach-Object {if (!$_.id.StartsWith("$url/") -or $_.id.Contains("..")){throw "job identity"}; $v=(Invoke-LabArm GET $_.id 2024-10-23).properties; [ordered]@{task=$v.runbook.name;state=$v.status;begin=$v.startTime;end=$v.endTime}})
}
function Get-TrgCost {
Assert-LabGroup
$bill=@{type='ActualCost';timeframe='MonthToDate';dataset=@{granularity='None';aggregation=@{cost=@{name='PreTaxCost';function='Sum'}}}}
$arg=@{Uri="https://management.azure.com$root/providers/Microsoft.CostManagement/query?api-version=2025-03-01";Method='Post';Headers=($hdr+@{'ClientType'="TrgLabCost"});TimeoutSec=60;MaximumRedirection=0}
$a=Invoke-WebRequest @arg -Body ($bill|ConvertTo-Json -Depth 10) -ContentType 'application/json' -SkipHttpErrorCheck

 $bytes=if($a.Content -is [byte[]]){$a.Content}else{[Text.Encoding]::UTF8.GetBytes([string]$a.Content)}
 if ($a.StatusCode -eq 200){return @{status=200;data=[Convert]::ToBase64String([byte[]]$bytes)}}
 return @{status=[int]$a.StatusCode}
}
function Get-TrgBundle {
 Assert-LabGroup
 $regional=Get-TrgRegional
 $actor=Invoke-LabArm GET "$root/providers/Microsoft.ManagedIdentity/userAssignedIdentities/uai-trg31-tfplan" 2023-01-31
 if(!$actor.properties.principalId -or $actor.properties.tenantId -ne $azsub.tenantId -or $actor.tags.campaign -cne $campaign){throw 'actor'}
 $identity=@{actor_id=$actor.properties.principalId;subscription_id=$subid;tenant_id=$azsub.tenantId;campaign=$campaign;environmentName=$azsub.environmentName;name=$azsub.name;state=$azsub.state;mode='create';phase='initial'}
 $auto=@(Get-TrgAutos)
 if(@($auto|Where-Object {$_.state -notin @('Completed','Failed') -or !$_.end}).Count){throw 'overlap'}
 $arm=Get-TrgCost
 $survey=& { . "$src/infra/survey.ps1" }
 $inv=$survey | ConvertFrom-Json -AsHashtable -DateKind String
 if($inv.aci.Count -or $inv.target.Count -or $inv.scope -cne "dedicated ARM only"){throw 'not cold'}
 $access=if (Get-Command Get-TrgRights -CommandType Function -ErrorAction SilentlyContinue){Get-TrgRights -TerraformPrincipal $actor.properties.principalId}else{$null}
 $stamp=[DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ')
 $projection=@{regional=$regional;identity=$identity;cost=$arm;survey=$inv;automation=$auto;rights=$access;stamp=$stamp}
 return $projection
}
