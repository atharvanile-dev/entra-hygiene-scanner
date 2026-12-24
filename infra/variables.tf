variable "subscription_id" {
  description = "Azure subscription ID for the resource group and Key Vault"
  type        = string
}

variable "github_repo" {
  description = "GitHub repository in owner/name form"
  type        = string
  default     = "atharvanile-dev/entra-hygiene-scanner"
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
  default     = {
    project = "entra-hygiene-scanner"
    owner   = "atharvanile-dev"
    env     = "lab"
  }
}
