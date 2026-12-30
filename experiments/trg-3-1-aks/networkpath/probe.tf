# The isolated UAI receives no permissions in this root. An authorized operator
# must verify its minimal grants and the live network before the separate probe.
resource "azapi_resource" "probe" {
  count     = var.launch_probe ? 1 : 0
  type      = "Microsoft.ContainerInstance/containerGroups@2023-05-01"
  name      = "aci-trg31-private-${local.review.attempt}"
  parent_id = local.group_id
  location  = local.region
  tags      = local.tags
  identity {
    type         = "UserAssigned"
    identity_ids = [azurerm_user_assigned_identity.probe.id]
  }
  body = {
    properties = {
      osType        = "Linux"
      restartPolicy = "Never"
      subnetIds     = [{ id = azurerm_subnet.probe.id }]
      dnsConfig     = { nameServers = ["168.63.129.16"] }
      # Deliberately omit ipAddress, ports, volumes, init containers, shell and credentials.
      imageRegistryCredentials = [{
        server   = local.registry
        identity = azurerm_user_assigned_identity.probe.id
      }]
      containers = [{
        name = "probe"
        properties = {
          image     = "${local.registry}/trg/private-check@sha256:${local.review.image_sha256}"
          resources = { requests = { cpu = 1, memoryInGB = 1.5 } }
          environmentVariables = [
            { name = "AZURE_CLIENT_ID", value = azurerm_user_assigned_identity.probe.client_id },
            { name = "TRG_PRIVATE_FQDN", value = local.review.fqdn },
            { name = "TRG_PRIVATE_ADDRESS", value = local.review.api_ip },
            { name = "TRG_CA_PEM_B64", value = local.review.ca_b64 },
            { name = "TRG_UID_SHA256", value = local.review.cluster_uid_sha256 },
            { name = "TRG_CA_SHA256", value = local.review.ca_sha256 },
            { name = "TRG_EXPIRES", value = local.review.valid_until },
            { name = "TRG_REVIEW_SHA256", value = var.review_sha256 }
          ]
        }
      }]
    }
  }
  depends_on = [azurerm_subnet_nat_gateway_association.probe, terraform_data.reviewed]
  lifecycle {
    prevent_destroy = true
    precondition {
      condition = try(
        local.review.aci_guard_verified == true && local.review.direct_grants_verified == true &&
        local.review.actor_id != azurerm_user_assigned_identity.probe.principal_id &&
        local.review.principal_id == azurerm_user_assigned_identity.probe.principal_id &&
        local.review.client_id == azurerm_user_assigned_identity.probe.client_id &&
        can(regex("^[a-f0-9]{12}$", local.review.attempt)) &&
        can(regex("^[a-f0-9]{64}$", local.review.image_sha256)) &&
        can(regex("^[a-z0-9.-]+[.]privatelink[.]francecentral[.]azmk8s[.]io$", local.review.fqdn)) &&
        startswith(base64decode(local.review.ca_b64), "-----BEGIN CERTIFICATE-----") &&
        !strcontains(base64decode(local.review.ca_b64), "PRIVATE KEY") &&
        sha256(base64decode(local.review.ca_b64)) == local.review.ca_sha256,
        false
      )
      error_message = "The ephemeral reader, its ACI stop, CA and namespace-read permission need independent approval."
    }
  }
}
