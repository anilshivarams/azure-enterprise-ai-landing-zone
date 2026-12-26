resource "azurerm_log_analytics_workspace" "ai_lz" {
  name                = "law-${var.workload_prefix}-01"
  location            = azurerm_resource_group.ai_lz.location
  resource_group_name = azurerm_resource_group.ai_lz.name
  sku                 = "PerGB2018"
  retention_in_days   = 90
  tags                = var.mandatory_tags
}

resource "azurerm_application_insights" "ai_lz" {
  name                = "appi-${var.workload_prefix}-01"
  location            = azurerm_resource_group.ai_lz.location
  resource_group_name = azurerm_resource_group.ai_lz.name
  workspace_id        = azurerm_log_analytics_workspace.ai_lz.id
  application_type    = "web"
  tags                = var.mandatory_tags
}

data "azurerm_client_config" "current" {}

# Note: Key Vault Private Endpoint (privatelink.vaultcore.azure.net) is omitted for brevity in this reference layout.
resource "azurerm_key_vault" "ai_lz" {
  name                          = "kv-${var.workload_prefix}-nonprod-01"
  location                      = azurerm_resource_group.ai_lz.location
  resource_group_name           = azurerm_resource_group.ai_lz.name
  tenant_id                     = data.azurerm_client_config.current.tenant_id
  sku_name                      = "standard"
  rbac_authorization_enabled    = true
  purge_protection_enabled      = true
  soft_delete_retention_days    = 90
  public_network_access_enabled = false
  tags                          = var.mandatory_tags
}
