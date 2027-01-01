#!/usr/bin/env bash
# Laboratoire dédié TRG 3.2 IngressNightmare. Aucune fonction en preview.
set -euo pipefail
az(){ command az "$@" | tr -d "\r"; }
step(){ echo "[$(date -u +%H:%M:%S)] $*"; }
LOC=swedencentral
RG=rg-trg32ing-261231
NAME=trg32ing
ACR=trg31ing261231
SRC_ACR=trg31img19d3b7b261229
SRC_RG=rg-trg31aks-19d3b7b-261229
TAGS=(campaign=trg32ing-261231 owner=trg31-research purpose=isolated-lab expiry=2027-01-05T22:00:00Z)

step group; az group create -n $RG -l $LOC --tags "${TAGS[@]}" -o none
az network nsg create -g $RG -n nsg-$NAME --tags "${TAGS[@]}" -o none
az network nsg rule create -g $RG --nsg-name nsg-$NAME -n deny-internet-inbound --priority 300 --direction Inbound --access Deny --protocol '*' --source-address-prefixes Internet --source-port-ranges '*' --destination-address-prefixes '*' --destination-port-ranges '*' -o none
step vnet; az network vnet create -g $RG -n vnet-$NAME --address-prefixes 10.182.0.0/20 --subnet-name aks-nodes --subnet-prefixes 10.182.0.0/24 --nsg nsg-$NAME --tags "${TAGS[@]}" -o none
SUBNET=$(az network vnet subnet show -g $RG --vnet-name vnet-$NAME -n aks-nodes --query id -o tsv)
step identity; az identity create -g $RG -n id-$NAME --tags "${TAGS[@]}" -o none
ID=$(az identity show -g $RG -n id-$NAME --query id -o tsv)
PID=$(az identity show -g $RG -n id-$NAME --query principalId -o tsv)
for i in 1 2 3 4 5 6; do az role assignment create --assignee-object-id $PID --assignee-principal-type ServicePrincipal --role "Network Contributor" --scope $SUBNET -o none && break || sleep 20; done
step acr; az acr create -g $RG -n $ACR --sku Basic --admin-enabled false --tags "${TAGS[@]}" -o none
SRC_ID=$(az acr show -g $SRC_RG -n $SRC_ACR --query id -o tsv)
imp() { az acr import -n $ACR --source "$1@$2" --registry $SRC_ID --repository "$1" -o none; echo "imported $1 $2"; }
imp trg/bg-agent sha256:eaa687bd913ae80edc7574a6e0af433de783bb873e05bf0a1e27c09da5d10b7a
imp trg/bg-bench sha256:2783749d9f8a84c24438b3d3f6df694606dbb24a4119b8ecbc681efa311c061d
imp trg/bg-control sha256:26a421d3ff747ba2ad861b0e230ca286e312ff19031f28c170f644670f09335b
imp trg/bg-gate sha256:891895af4101503a7e0da62eb62e140abeacb08044c560dbf3beb5dc19c0eb7a
imp trg/ingress-nginx/controller sha256:14b086caae811a1cb3cae9b6c316042c157c6bbde046f1fc7a5297012a2c92bb
imp trg/ingress-nginx/controller sha256:5c2a1b6c03c4d18ecf14685d21a32bf6763a022f6f8cc07e9578f6cd5eca6180
sleep 30
step aks; az aks create -g $RG -n aks-$NAME -l $LOC --tags "${TAGS[@]}" \
  --kubernetes-version 1.35.10 --tier free \
  --nodepool-name system --node-count 2 --node-vm-size Standard_D4as_v7 --os-sku Ubuntu \
  --node-osdisk-type Managed --node-osdisk-size 64 --max-pods 110 \
  --nodepool-labels trg31.io/disposable=true \
  --network-plugin azure --network-plugin-mode overlay --network-dataplane cilium --network-policy cilium \
  --pod-cidr 10.184.0.0/16 --service-cidr 10.186.0.0/22 --dns-service-ip 10.186.0.10 \
  --vnet-subnet-id $SUBNET --assign-identity $ID --outbound-type loadBalancer --load-balancer-sku standard \
  --enable-private-cluster --disable-public-fqdn \
  --enable-aad --enable-azure-rbac --disable-local-accounts \
  --enable-oidc-issuer --enable-workload-identity \
  --auto-upgrade-channel none --node-os-upgrade-channel None \
  --attach-acr $ACR --no-ssh-key -o none
CID=$(az aks show -g $RG -n aks-$NAME --query id -o tsv)
ME=$(az ad signed-in-user show --query id -o tsv)
az role assignment create --assignee-object-id $ME --assignee-principal-type User --role "Azure Kubernetes Service RBAC Cluster Admin" --scope $CID -o none
echo CLUSTER_READY
