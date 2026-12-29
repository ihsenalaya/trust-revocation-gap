terraform {
  required_version = ">= 1.8.0, < 2.0.0"

  required_providers {
    azurerm = {
      source  = "hashicorp/azurerm"
      version = "= 4.70.0"
    }
  }

  backend "azurerm" {
    use_azuread_auth = true
    container_name   = "tfstate"
    key              = "cluster.tfstate"
  }
}

provider "azurerm" {
  features {}
  subscription_id                 = var.subscription_id
  tenant_id                       = var.tenant_id
  resource_provider_registrations = "none"
  storage_use_azuread             = true
}

variable "subscription_id" {
  description = "Abonnement épinglé par le gestionnaire Azure."
  type        = string
  sensitive   = true
  nullable    = false
}

variable "tenant_id" {
  description = "Tenant épinglé par le gestionnaire Azure."
  type        = string
  sensitive   = true
  nullable    = false
}

variable "plan_sha256" {
  description = "SHA-256 du plan de campagne contrôlé, transmis hors dépôt."
  type        = string
  nullable    = false
  validation {
    condition     = can(regex("^[0-9a-f]{64}$", var.plan_sha256)) && var.plan_sha256 != "0000000000000000000000000000000000000000000000000000000000000000"
    error_message = "Empreinte de plan absente ou incorrecte."
  }
}

variable "admission_file" {
  description = "Fichier de décision du gestionnaire dans un répertoire privé éphémère Azure."
  type        = string
  default     = ""
  sensitive   = true
  nullable    = false
}

variable "admission_sha256" {
  description = "Empreinte du reçu obtenue d'une autorité distincte du fichier présenté."
  type        = string
  default     = ""
  sensitive   = true
  nullable    = false
}

variable "bootstrap_command" {
  description = "Activer seulement pendant l'entrée initiale si aucun accès privé direct n'est disponible."
  type        = bool
  default     = false
  nullable    = false
}

variable "bootstrap_principal_id" {
  description = "Object ID du seul principal de service d'orchestration préalablement vérifié."
  type        = string
  sensitive   = true
  default     = ""
  nullable    = false
}
