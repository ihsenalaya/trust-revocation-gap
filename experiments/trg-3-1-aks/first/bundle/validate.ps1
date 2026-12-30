. "$PSScriptRoot/../../infra/control.ps1"
$here=(Resolve-Path "$PSScriptRoot/../../gitops/extension").Path
. "$here/runq.ps1"
$role=& "$PSScriptRoot/../../infra/pull-decision.ps1"|ConvertFrom-Json
if(!$role.verified){throw 'pull'}
$task=(Invoke-LabArm GET "$root/providers/Microsoft.ContainerRegistry/registries/$acr/runs/dd15" 2019-06-01-preview).properties
if($task.status -ne 'Succeeded' -or $task.outputImages.Count -ne 1 -or $task.outputImages[0].repository -cne 'trg/q1-source'){throw 'build'}
$params=Get-Q1Parameters
if((Get-Q1Receipt opening).n -or (Get-Q1Receipt result).n){throw 'existing attempt'}
$results=foreach($name in 'pins','q1'){
 $template=[IO.File]::ReadAllText("$PSScriptRoot/$name.json")|ConvertFrom-Json -AsHashtable
 $old=[IO.File]::ReadAllText("$here/$name.json")|ConvertFrom-Json -AsHashtable
 $props=$template.resources[0].properties
 $oldProps=$old.resources[0].properties
 if($task.outputImages[0].digest -cne $props.ociRepository.repositoryRef.digest -or $props.ociRepository.insecure -ne $false -or
    $props.sourceKind -ne 'OCIRepository' -or $props.namespace -cne $oldProps.namespace -or $props.scope -ne 'namespace' -or
    $template.resources[0].name -cne $old.resources[0].name){throw 'identity'}
 if($name -eq 'q1' -and ($props.kustomizations|ConvertTo-Json -Compress -Depth 40) -cne ($oldProps.kustomizations|ConvertTo-Json -Compress -Depth 40)){throw 'trial change'}
 $values=if($name -eq 'q1'){$params}else{@{registry=$params.registry}}
 $body=@{properties=@{mode='Incremental';template=$template;parameters=$values}}
 $dep="$root/providers/Microsoft.Resources/deployments/trg31-validate-oci-$name"
 $r=Invoke-WebRequest -Method POST -Uri "https://management.azure.com$dep/validate?api-version=2022-09-01" -Headers $hdr -ContentType 'application/json' -Body ($body|ConvertTo-Json -Depth 85 -Compress) -SkipHttpErrorCheck -TimeoutSec 90 -MaximumRedirection 0
 $v=$r.Content|ConvertFrom-Json
 $errors=@($v.error.code,$v.error.details.code,$v.error.details.details.code)|Where-Object {$_}
 @{name=$name;http=$r.StatusCode;state=$v.properties.provisioningState;template=$v.properties.templateHash;items=$v.properties.validatedResources.Count;codes=@($errors);sent=$false}
}
@{at=[datetime]::UtcNow.ToString("o");role=$role.role;digest=$task.outputImages[0].digest;validation=@($results)}|ConvertTo-Json -Depth 6 -Compress
