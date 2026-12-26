resource "azurerm_cognitive_account" "openai_primary" {
  name                          = "aoai-${var.workload_prefix}-pri-01"
  location                      = var.primary_location
  resource_group_name           = azurerm_resource_group.ai_lz.name
  kind                          = "OpenAI"
  sku_name                      = "S0"
  custom_subdomain_name         = "aoai-${var.workload_prefix}-pri-01"
  public_network_access_enabled = false
  local_auth_enabled            = false

  identity {
    type = "SystemAssigned"
  }

  tags = var.mandatory_tags
}

resource "azurerm_cognitive_account" "openai_secondary" {
  name                          = "aoai-${var.workload_prefix}-sec-01"
  location                      = var.secondary_location
  resource_group_name           = azurerm_resource_group.ai_lz.name
  kind                          = "OpenAI"
  sku_name                      = "S0"
  custom_subdomain_name         = "aoai-${var.workload_prefix}-sec-01"
  public_network_access_enabled = false
  local_auth_enabled            = false

  identity {
    type = "SystemAssigned"
  }

  tags = var.mandatory_tags
}

resource "azurerm_private_endpoint" "openai_primary" {
  name                = "pe-${var.workload_prefix}-aoai-pri"
  location            = azurerm_resource_group.ai_lz.location
  resource_group_name = azurerm_resource_group.ai_lz.name
  subnet_id           = azurerm_subnet.private_endpoints.id
  tags                = var.mandatory_tags

  private_service_connection {
    name                           = "psc-aoai-primary"
    private_connection_resource_id = azurerm_cognitive_account.openai_primary.id
    subresource_names              = ["account"]
    is_manual_connection           = false
  }

  private_dns_zone_group {
    name                 = "openai-dns-group"
    private_dns_zone_ids = [azurerm_private_dns_zone.openai.id]
  }
}

resource "azurerm_private_endpoint" "openai_secondary" {
  name                = "pe-${var.workload_prefix}-aoai-sec"
  location            = azurerm_resource_group.ai_lz.location
  resource_group_name = azurerm_resource_group.ai_lz.name
  subnet_id           = azurerm_subnet.private_endpoints.id
  tags                = var.mandatory_tags

  private_service_connection {
    name                           = "psc-aoai-secondary"
    private_connection_resource_id = azurerm_cognitive_account.openai_secondary.id
    subresource_names              = ["account"]
    is_manual_connection           = false
  }

  private_dns_zone_group {
    name                 = "openai-dns-group"
    private_dns_zone_ids = [azurerm_private_dns_zone.openai.id]
  }
}
