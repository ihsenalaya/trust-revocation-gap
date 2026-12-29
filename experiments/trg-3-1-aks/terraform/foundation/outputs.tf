output "resource_group_name" {
  value = azurerm_resource_group.lab.name
}

output "location" {
  value = azurerm_resource_group.lab.location
}

output "identity_id" {
  value     = azurerm_user_assigned_identity.test.id
  sensitive = true
}

output "identity_client_id" {
  value     = azurerm_user_assigned_identity.test.client_id
  sensitive = true
}

output "identity_principal_id" {
  value     = azurerm_user_assigned_identity.test.principal_id
  sensitive = true
}

output "primary_account_name" {
  value     = azapi_resource.account["a"].name
  sensitive = true
}

output "secondary_account_name" {
  value     = azapi_resource.account["b"].name
  sensitive = true
}

output "append_role_id" {
  value     = azurerm_role_definition.append_verify.role_definition_resource_id
  sensitive = true
}
