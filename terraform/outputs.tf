output "apim_gateway_url" {
  description = "Azure APIM AI Gateway base URL."
  value       = azurerm_api_management.ai_gateway.gateway_url
}

output "apim_principal_id" {
  description = "System-Assigned Managed Identity principal ID for the AI Gateway."
  value       = azurerm_api_management.ai_gateway.identity[0].principal_id
}

output "log_analytics_workspace_id" {
  description = "Log Analytics workspace ID for AI telemetry and ISO/IEC 42001 audit retention."
  value       = azurerm_log_analytics_workspace.ai_lz.id
}

output "openai_primary_id" {
  description = "Resource ID of the primary private Azure OpenAI account."
  value       = azurerm_cognitive_account.openai_primary.id
}
