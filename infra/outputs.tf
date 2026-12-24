# None of these are secrets: they are identifiers. They go into GitHub as
# environment VARIABLES, not secrets.

output "AZURE_CLIENT_ID" {
  value = azuread_application.ci.client_id
}

output "AZURE_TENANT_ID" {
  value = data.azuread_client_config.current.tenant_id
}

output "AZURE_SUBSCRIPTION_ID" {
  value = var.subscription_id
}

output "KEY_VAULT_NAME" {
  value = azurerm_key_vault.scanner.name
}

output "FEDERATION_SUBJECT" {
  value = local.federation_subject
}
