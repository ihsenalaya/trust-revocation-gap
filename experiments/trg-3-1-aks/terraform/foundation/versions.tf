terraform {
  required_version = ">= 1.10.0, < 2.0.0"
  required_providers {
    azurerm   = {
      source  = "hashicorp/azurerm"
      version = "= 4.70.0"
    }
    azapi     = {
      source  = "Azure/azapi"
      version = "= 2.5.0"
    }
  }

  # This container, its executor and its three grants are external to this state.
  backend "azurerm" {
    storage_account_name = "trg31apr19d3b7b261229"
    container_name       = "tfstate"
    key                  = "foundation.tfstate"
    use_azuread_auth     = true
    use_msi              = true
    use_cli              = false
  }
}

provider "azurerm" {
  subscription_id                 = var.subscription_id
  resource_provider_registrations = "none"
  storage_use_azuread             = true
  use_msi                         = true
  use_cli                         = false
  features {
    storage {
      data_plane_available = false
    }
    resource_group {
      prevent_deletion_if_contains_resources = true
    }
  }
}

provider "azapi" {
  subscription_id            = var.subscription_id
  use_msi                    = true
  use_cli                    = false
  skip_provider_registration = true
  disable_default_output     = true
}
