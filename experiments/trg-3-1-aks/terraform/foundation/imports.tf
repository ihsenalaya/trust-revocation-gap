# Values and keys are available before refresh. No import needs a new object.
import {
  to = azurerm_resource_group.lab
  id = local.group_id
}

import {
  to = azurerm_user_assigned_identity.test
  id = local.test_id
}

import {
  to = azurerm_role_definition.append_verify
  id = "${var.append_role_resource_id}|${local.group_id}"
}

import {
  for_each = local.accounts
  to       = azapi_resource.account[each.key]
  id       = "${local.account_ids[each.key]}?api-version=2023-05-01"
}

import {
  for_each = local.containers
  to       = azurerm_storage_container.lab[each.key]
  id       = local.container_ids[each.key]
}

import {
  for_each = local.evidence
  to       = azurerm_storage_container_immutability_policy.evidence[each.key]
  id       = "${local.container_ids[each.key]}/immutabilityPolicies/default"
}

import {
  for_each = local.grants
  to       = azapi_resource.grant[each.key]
  id       = "${local.grant_ids[each.key]}?api-version=2022-04-01"
}
