# Identity-as-code for the scheduled scanner.
#
# Run locally by a tenant admin, NOT by the pipeline: granting Graph permissions
# needs admin rights, and a CI identity should never hold those.
#
# Creates:
#   - an app registration + service principal for CI, owned by you
#   - a federated credential that trusts ONLY GitHub Actions jobs running in the
#     "scan" environment of your repo (no client secret, no certificate)
#   - the read-only Graph permission Application.Read.All, admin-consented
#   - a Key Vault (RBAC mode) holding the scanner's alert webhook URL, readable
#     only by the CI identity

terraform {
  required_version = ">= 1.6"
  required_providers {
    azurerm = { source = "hashicorp/azurerm", version = "~> 4.0" }
    azuread = { source = "hashicorp/azuread", version = "~> 3.0" }
    random  = { source = "hashicorp/random", version = "~> 3.6" }
    time    = { source = "hashicorp/time", version = "~> 0.12" }
  }
}

provider "azurerm" {
  features {}
  subscription_id = var.subscription_id
}

provider "azuread" {}

data "azuread_client_config" "current" {}
data "azurerm_client_config" "current" {}

# Microsoft Graph's service principal, used to look up permission IDs by name
data "azuread_service_principal" "msgraph" {
  client_id = "00000003-0000-0000-c000-000000000000"
}

locals {
  owners             = [data.azuread_client_config.current.object_id]
  graph_read_role    = data.azuread_service_principal.msgraph.app_role_ids["Application.Read.All"]
  federation_subject = "repo:${var.github_repo}:environment:${var.github_environment}"
}

# --------------------------------------------------------------------------- #
# CI identity: app registration, service principal, federated credential
# --------------------------------------------------------------------------- #
resource "azuread_application" "ci" {
  display_name = "entra-hygiene-scanner-ci"
  owners       = local.owners # never ownerless, the scanner's own rule

  required_resource_access {
    resource_app_id = data.azuread_service_principal.msgraph.client_id
    resource_access {
      id   = local.graph_read_role
      type = "Role"
    }
  }
}

resource "azuread_service_principal" "ci" {
  client_id = azuread_application.ci.client_id
  owners    = local.owners
}

# Admin consent for Application.Read.All (read-only)
resource "azuread_app_role_assignment" "graph_read" {
  app_role_id         = local.graph_read_role
  principal_object_id = azuread_service_principal.ci.object_id
  resource_object_id  = data.azuread_service_principal.msgraph.object_id
}

# Workload identity federation: GitHub's OIDC token for this repo + environment
# is exchanged for an Entra token. Nothing secret is stored anywhere.
resource "azuread_application_federated_identity_credential" "github" {
  #checkov:skip=CKV_AZURE_249:False positive. Subject is pinned to one repo and environment using GitHub's ID-based format (owner@id/repo@id), which this rule's regex does not yet recognise. No wildcards.
  application_id = azuread_application.ci.id
  display_name   = "github-${var.github_environment}"
  description    = "GitHub Actions, ${var.github_repo}, environment ${var.github_environment}"
  audiences      = ["api://AzureADTokenExchange"]
  issuer         = "https://token.actions.githubusercontent.com"
  subject        = "repo:${var.github_repo}:environment:${var.github_environment}"
}

# --------------------------------------------------------------------------- #
# Key Vault for the scanner's configuration secret
# --------------------------------------------------------------------------- #
resource "random_string" "suffix" {
  length  = 6
  special = false
  upper   = false
}

resource "azurerm_resource_group" "scanner" {
  name     = "rg-entra-hygiene-scanner"
  location = var.location
  tags     = var.tags
}

resource "azurerm_key_vault" "scanner" {
  #checkov:skip=CKV_AZURE_109:Lab vault is reached from GitHub-hosted runners with no fixed IPs; access is limited by Entra RBAC instead.
  #checkov:skip=CKV_AZURE_189:Same reason as CKV_AZURE_109; public network access is required for GitHub-hosted runners.
  #checkov:skip=CKV2_AZURE_32:Private endpoint needs a VNet and self-hosted runner, out of scope for this lab.
  name                       = "kv-entrascan-${random_string.suffix.result}"
  location                   = azurerm_resource_group.scanner.location
  resource_group_name        = azurerm_resource_group.scanner.name
  tenant_id                  = data.azurerm_client_config.current.tenant_id
  sku_name                   = "standard"
  enable_rbac_authorization  = true # Azure RBAC, not legacy access policies
  purge_protection_enabled   = true
  soft_delete_retention_days = 7
  tags                       = var.tags
}

# You can create and rotate the secret
resource "azurerm_role_assignment" "kv_officer_admin" {
  scope                = azurerm_key_vault.scanner.id
  role_definition_name = "Key Vault Secrets Officer"
  principal_id         = data.azurerm_client_config.current.object_id
}

# The CI identity can only read secrets, nothing else
resource "azurerm_role_assignment" "kv_reader_ci" {
  scope                = azurerm_key_vault.scanner.id
  role_definition_name = "Key Vault Secrets User"
  principal_id         = azuread_service_principal.ci.object_id
}

# RBAC changes take a short while to reach Key Vault's data plane
resource "time_sleep" "rbac_propagation" {
  depends_on      = [azurerm_role_assignment.kv_officer_admin]
  create_duration = "60s"
}

resource "azurerm_key_vault_secret" "alert_webhook" {
  name            = "alert-webhook-url"
  value           = var.alert_webhook_url
  key_vault_id    = azurerm_key_vault.scanner.id
  content_type    = "text/plain"
  expiration_date = timeadd(timestamp(), "8760h") # 1 year, forces regular rotation
  depends_on      = [time_sleep.rbac_propagation]

  lifecycle {
    ignore_changes = [expiration_date]
  }
}
