. "$PSScriptRoot/control.ps1"
Assert-LabGroup
$bill=@{type='ActualCost';timeframe='MonthToDate';dataset=@{granularity='None';aggregation=@{cost=@{name='PreTaxCost';function='Sum'}}}}
$arg=@{Uri="https://management.azure.com$root/providers/Microsoft.CostManagement/query?api-version=2025-03-01";Method='Post';Headers=($hdr+@{'ClientType'="TrgLabCost"});TimeoutSec=60;MaximumRedirection=0}
$a=Invoke-WebRequest @arg -Body ($bill|ConvertTo-Json -Depth 10) -ContentType 'application/json' -SkipHttpErrorCheck
if ($a.StatusCode -eq 200){$rows=($a.Content|ConvertFrom-Json).properties.rows; 'Posted rows '+$rows.Count; $rows |Select-Object -first 1}
else{"HTTP $($a.Statuscode)"; $a.Headers.Keys|Where-Object {$_ -match 'retry'} |ForEach-Object {"$_ $($a.Headers[$_])"}}
