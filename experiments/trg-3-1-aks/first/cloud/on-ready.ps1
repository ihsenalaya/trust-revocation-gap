. "$PSScriptRoot/../../infra/control.ps1"
. "$PSScriptRoot/../../control/review/region.ps1"
$here=(Resolve-Path "$PSScriptRoot/../../gitops/extension").Path
. "$here/runq.ps1"
$acct="$root/providers/Microsoft.Automation/automationAccounts/aa-trg31-q1-19d3b7b"
$ver='2024-10-23';$logic='2019-05-01'
$Batch='q1-once-v4'
$rb="$acct/runbooks/$Batch"
$wf="$root/providers/Microsoft.Logic/workflows/trg31-q1-guard-02"
$target="$root/providers/Microsoft.ContainerService/managedClusters/$aks"
$reg="$root/providers/Microsoft.ContainerRegistry/registries/$acr"
$labels=@{owner=$tags.owner;campaign=$campaign;qualification='q1-only';expiry=$tags.expiry}
if([datetime]::UtcNow -gt ([datetime]'2026-12-30T03:04:00Z').ToUniversalTime()){throw "late"}
$cl=Invoke-LabArm GET $target 2026-03-01
if($cl.properties.powerState.code -ne 'Stopped' -or $cl.properties.provisioningState -ne 'Succeeded' -or (Get-TrgHash $cl.properties.resourceUID) -cne "91326d32e194cefeb1b8729295da2d84ebe3f88e5634ca247a77fa6c6c4ce1a5"){throw "cluster"}
$guard=Invoke-LabArm GET $wf $logic
$run=(Invoke-LabArm GET "$wf/runs" $logic).value
if($run.Count -ne 1 -or $run[0].properties.status -ne 'Running' -or $run[0].properties.workflow.id -ine "$wf/versions/$($guard.properties.version)" -or $guard.properties.parameters.target.value -ine $target){throw 'guard'}
$act=Invoke-LabArm GET "$acct/jobs" $ver
if($act.nextLink -or $act.value.Count -ne 1 -or $act.value[0].properties.status -ne 'Failed' -or $act.value[0].properties.runbook.name -ne 'q1-once-v2'){throw 'session started'}
$a=Invoke-LabArm GET $acct $ver
if($a.tags.campaign -cne $campaign -or $a.tags.qualification -cne "q1-only" -or !$a.properties.disableLocalAuth -or $a.properties.publicNetworkAccess -ne $false){throw 'account'}
$extId="$target/providers/Microsoft.KubernetesConfiguration/extensions/trg31-flux"
$p=(Invoke-LabArm GET $extId 2025-03-01).properties
if($p.provisioningState -ne 'Failed' -or $p.version -ne '1.26.7' -or $p.extensionType -ine 'microsoft.flux' -or $p.statuses[0].message -notmatch 'Managed Cluster is not in Running state'){throw 'not the observed fault'}
if((Get-Q1Receipt opening).n -or (Get-Q1Receipt result).n){throw 'prior measurement'}
$pub=Invoke-LabArm GET $rb $ver
if($pub.properties.state -ne 'Published' -or $pub.tags.campaign -cne $campaign){throw 'unknown code'}
function Read-VerifiedQ1Program {
 $get=Invoke-WebRequest -Method GET -Headers $hdr -Uri "https://management.azure.com$rb/content?api-version=$ver" -MaximumRedirection 0 -SkipHttpErrorCheck
 if($get.StatusCode -ne 200){throw 'program'}
 $str=if($get.Content -is [byte[]]){[Text.Encoding]::UTF8.GetString($get.Content)}else{[string]$get.Content}
 return $str.Trim([char]0xfeff).Replace("`r","").Trim()
}
$prior=Read-VerifiedQ1Program
if((Get-TrgHash ($prior+"`n")) -ne "96aed501b7c4c5809cbb8d85cc477837ad16ba04fa8801641c1cf0b4a68c1bda"){throw "prior code"}
$enc=[regex]::Match($prior,'b64decode\("([A-Za-z0-9+/=]+)"\)').Groups[1].Value
if(!$enc){throw 'bindings'}
$source=[IO.File]::ReadAllText("$PSScriptRoot/session.py").Replace('__ARM_BINDINGS__',$enc)
$job=(Invoke-LabArm GET "$acct/jobSchedules" $ver).value|Where-Object {$_.properties.runbook.name -ceq $Batch}
if(!$job -or $job.properties.schedule.name -cne 'resume-q1-20261230-b'){throw 'schedule'}
$name='q1-reconcile-flux'
$actions=@('Microsoft.KubernetesConfiguration/extensions/write')
$roles=Invoke-LabArm GET "$root/providers/Microsoft.Authorization/roleDefinitions" 2022-04-01
$preexisting=$roles.value|Where-Object {$_.properties.roleName -ceq "$campaign-$name"}
if(!$preexisting){$null=New-TrgRole $name $actions @()}
$role=Invoke-LabArm GET "$root/providers/Microsoft.Authorization/roleDefinitions/$(New-TrgGuid "$root/$name")" 2022-04-01
if($role.properties.roleName -cne "$campaign-$name" -or $role.properties.permissions.Count -ne 1 -or $role.properties.permissions[0].dataActions.Count -or (Compare-Object @($role.properties.permissions[0].actions) $actions)){throw 'role mismatch'}
$assignments=Invoke-LabArm GET "$extId/providers/Microsoft.Authorization/roleAssignments" 2022-04-01
if($assignments.nextLink){throw 'partial'}
if(!@($assignments.value|Where-Object {$_.properties.scope -ieq $extId -and $_.properties.principalId -ieq $a.identity.principalId -and $_.properties.roleDefinitionId -ieq $role.id}).Count){
 Grant-TrgRole $extId $a.identity.principalId $role.id ServicePrincipal
}
$uri="https://management.azure.com$rb/draft/content?api-version=$ver"
$bytes=[Text.Encoding]::UTF8.GetBytes($source)
$w=Invoke-WebRequest -Method PUT -Headers $hdr -Uri $uri -Body $bytes -ContentType 'text/plain; charset=utf-8' -MaximumRedirection 0 -SkipHttpErrorCheck
if ($w.StatusCode -notin @(200,201,202)){throw "draft $($w.StatusCode)"}
for($i=0;$i -lt 12;$i++){
 $get=Invoke-WebRequest -Method GET -Headers $hdr -Uri $uri -MaximumRedirection 0 -SkipHttpErrorCheck
 $str=if($get.Content -is [byte[]]){[Text.Encoding]::UTF8.GetString($get.Content)}else{[string]$get.Content}
 if ($get.StatusCode -eq 200 -and $str.Trim([char]0xfeff).Replace("`r","").Trim() -ceq $source.Trim()){break}
 Start-Sleep -Seconds 2
}
if ($i -eq 12){throw "draft mismatch $($get.StatusCode) $($str.Length) $($source.Length)"}
$null=Invoke-LabArm POST "$rb/publish" $ver
for($i=0;$i -lt 18;$i++){
 $pub=Invoke-LabArm GET $rb $ver
 if ($pub.properties.state -eq 'Published'){break}
 Start-Sleep -Seconds 2
}
if ($i -eq 18){throw 'publish timeout'}


if((Read-VerifiedQ1Program) -cne $source.Trim()){throw 'published content'}
@{at=[datetime]::UtcNow.ToString('o');code_sha256=(Get-TrgHash $source);scope='trg31-flux only';action='retry on verified running target';version='1.26.7';same_parameters=$true}|ConvertTo-Json -Compress
