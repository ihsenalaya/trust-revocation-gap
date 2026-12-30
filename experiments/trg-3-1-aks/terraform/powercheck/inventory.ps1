. "$PSScriptRoot/../../infra/control.ps1"
Assert-LabGroup
$target="$root/providers/Microsoft.ContainerService/managedClusters/$aks"
$cluster=Invoke-LabArm GET $target 2026-03-01
if($cluster.tags.qualification -cne "power-only-v1" -or $cluster.tags.owner -cne $tags.owner -or $cluster.tags.campaign -cne $campaign -or $cluster.id -ine $target){throw 'ownership'}
$profile=Invoke-LabArm GET "$target/agentPools/system" 2026-03-01
$pool=$profile.properties
$net=Invoke-LabArm GET "$root/providers/Microsoft.Network/virtualNetworks/vnet-$campaign" 2024-05-01
$rules=Invoke-LabArm GET "$root/providers/Microsoft.Network/networkSecurityGroups/nsg-$campaign" 2024-05-01
$deny=@($rules.properties.securityRules|Where-Object {$_.properties.direction -eq "Inbound" -and $_.properties.access -eq "Deny" -and $_.properties.sourceAddressPrefix -eq "Internet" -and $_.properties.destinationPortRange -eq "*" -and $_.properties.priority -eq 300})
$cfg=$cluster.properties
$subnets=@($net.properties.subnets|Where-Object {$_.id -ieq $pool.vnetSubnetID -and $_.properties.networkSecurityGroup.id -ieq $rules.id})
$cli=az aks show --name $aks --resource-group $rgname --subscription $subid --only-show-errors --query '{power:powerState.code,status:provisioningState,nodes:agentPoolProfiles[0].count,private:apiServerAccessProfile.enablePrivateCluster,run:apiServerAccessProfile.disableRunCommand,version:kubernetesVersion}' -o json |ConvertFrom-Json
if($LASTEXITCODE -ne 0){throw 'az aks show'}
$out=[ordered]@{
 utc=[datetime]::UtcNow.ToString("o");power=$cfg.powerState.code;provisioning=$cfg.provisioningState
 cli=$cli;pool=$pool.provisioningState;pool_power=$pool.powerState.code;size=$pool.count;vm=$pool.vmSize
 version=$pool.currentOrchestratorVersion;os=$pool.osSKU;image=$pool.nodeImageVersion
 peering_count=@($net.properties.virtualNetworkPeerings|Where-Object {$_}).Count
 linked_subnets=$subnets.Count;inbound_denies=$deny.Count;custom_rules=$rules.properties.securityRules.Count
 no_node_public=($pool.enableNodePublicIP -eq $false);private=$cfg.apiServerAccessProfile.enablePrivateCluster;command_closed=$cfg.apiServerAccessProfile.disableRunCommand
 private_fqdn_present=[bool]$cfg.privateFQDN;no_local=$cfg.disableLocalAccounts;outbound=$cfg.networkProfile.outboundType
}
if(!$out.private -or !$out.no_node_public -or !$out.command_closed -or !$out.no_local -or $out.peering_count -or $out.linked_subnets -ne 1 -or $deny.Count -ne 1 -or $out.custom_rules -ne 1 -or $cli.power -ne $out.power -or $cli.status -ne $out.provisioning -or $cli.nodes -ne $out.size){
 $out.discrepancy=$true
}else{$out.discrepancy=$false}
$out|ConvertTo-Json -Compress -Depth 6
