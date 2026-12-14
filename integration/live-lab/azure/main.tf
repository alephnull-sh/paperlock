terraform {
  required_version = ">= 1.5.0"
  required_providers {
    azuread = {
      source  = "hashicorp/azuread"
      version = ">= 3.0"
    }
    azurerm = {
      source  = "hashicorp/azurerm"
      version = ">= 4.0"
    }
    azapi = {
      source  = "Azure/azapi"
      version = ">= 1.13"
    }
  }
}

provider "azurerm" {
  features {}
  subscription_id = var.subscription_id
}

variable "subscription_id" {
  type = string
}

variable "location" {
  type    = string
  default = "eastus"
}

variable "github_repo" {
  type    = string
  default = "alephnull-sh/paperlock"
}

variable "github_owner_id" {
  type    = string
  default = "152649220"
}

variable "github_repo_id" {
  type    = string
  default = "1475197463"
}

data "azuread_client_config" "current" {}

locals {
  owner_login = split("/", var.github_repo)[0]
  repo_name   = split("/", var.github_repo)[1]
}

resource "azurerm_resource_group" "lab" {
  name     = "rg-paperlock-live-lab"
  location = var.location
}

# 1. Auditor User-Assigned Managed Identity (granted Subscription Reader; assign Global Reader or Application.Read.All in Entra for App discovery)
resource "azurerm_user_assigned_identity" "auditor" {
  name                = "id-paperlock-ci-auditor"
  location            = azurerm_resource_group.lab.location
  resource_group_name = azurerm_resource_group.lab.name
}

resource "azurerm_role_assignment" "auditor_sub_reader" {
  scope                = "/subscriptions/${var.subscription_id}"
  role_definition_name = "Reader"
  principal_id         = azurerm_user_assigned_identity.auditor.principal_id
}

resource "azurerm_federated_identity_credential" "auditor_legacy_sub" {
  name                = "auditor-live-lab-legacy"
  resource_group_name = azurerm_resource_group.lab.name
  parent_id           = azurerm_user_assigned_identity.auditor.id
  audience            = ["api://AzureADTokenExchange"]
  issuer              = "https://token.actions.githubusercontent.com"
  subject             = "repo:${var.github_repo}:environment:live-lab"
}

resource "azurerm_federated_identity_credential" "auditor_immutable_sub" {
  name                = "auditor-live-lab-immutable"
  resource_group_name = azurerm_resource_group.lab.name
  parent_id           = azurerm_user_assigned_identity.auditor.id
  audience            = ["api://AzureADTokenExchange"]
  issuer              = "https://token.actions.githubusercontent.com"
  subject             = "repo:${local.owner_login}@${var.github_owner_id}/${local.repo_name}@${var.github_repo_id}:environment:live-lab"
}

# 2. Dummy Fixture UAMI (0 RBAC roles attached!): Flexible FIC (`claimsMatchingExpression`) via ARM 2025-01-31-preview
resource "azurerm_user_assigned_identity" "fixture_ffic" {
  name                = "id-paperlock-lab-ffic-wildcard"
  location            = azurerm_resource_group.lab.location
  resource_group_name = azurerm_resource_group.lab.name
}

resource "azapi_resource" "fixture_uami_ffic" {
  type      = "Microsoft.ManagedIdentity/userAssignedIdentities/federatedIdentityCredentials@2025-01-31-preview"
  name      = "ffic-branch-wildcard"
  parent_id = azurerm_user_assigned_identity.fixture_ffic.id
  body = jsonencode({
    properties = {
      issuer    = "https://token.actions.githubusercontent.com"
      audiences = ["api://AzureADTokenExchange"]
      claimsMatchingExpression = {
        value           = "claims['repository_id'] eq '${var.github_repo_id}' and claims['ref'] matches 'refs/heads/*'"
        languageVersion = 1
      }
    }
  })
}

# 3. Dummy Fixture Entra App (0 permissions): Subject template drift (@id subject on default-template repo)
resource "azuread_application" "fixture_drift" {
  display_name = "paperlock-lab-sub-template-drift"
}

resource "azuread_application_federated_identity_credential" "fixture_drift_main" {
  application_id = azuread_application.fixture_drift.id
  display_name   = "mismatched-id-subject"
  issuer         = "https://token.actions.githubusercontent.com"
  subject        = "repo:${local.owner_login}@${var.github_owner_id}/${local.repo_name}@${var.github_repo_id}:ref:refs/heads/main"
  audiences      = ["api://AzureADTokenExchange"]
}

output "PAPERLOCK_LAB_AZURE_CLIENT_ID" {
  value = azurerm_user_assigned_identity.auditor.client_id
}

output "PAPERLOCK_LAB_AZURE_TENANT_ID" {
  value = data.azuread_client_config.current.tenant_id
}

output "PAPERLOCK_LAB_AZURE_SUBSCRIPTION_ID" {
  value = var.subscription_id
}
