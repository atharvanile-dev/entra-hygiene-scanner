variable "subscription_id" {
  description = "Azure subscription ID for the resource group and Key Vault"
  type        = string
}

variable "github_repo" {
  description = "Repository as it appears in GitHub's OIDC subject claim. GitHub uses the ID-based form owner@ownerId/repo@repoId, so a deleted and re-created repo with the same name cannot reuse this trust."
  type        = string
  default     = "atharvanile-dev@358728589/entra-hygiene-scanner@1500861956"
}

variable "github_environment" {
  description = "GitHub environment allowed to sign in as the CI identity"
  type        = string
  default     = "scan"
}

variable "location" {
  description = "Azure region"
  type        = string
  default     = "centralindia"
}

variable "alert_webhook_url" {
  description = "Webhook for scan alerts (Teams, Slack or Discord). Use 'none' to disable."
  type        = string
  default     = "none"
  sensitive   = true
}

variable "tags" {
  description = "Tags applied to Azure resources"
  type        = map(string)
  default = {
    project = "entra-hygiene-scanner"
    owner   = "atharvanile-dev"
    env     = "lab"
  }
}
