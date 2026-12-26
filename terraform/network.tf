resource "azurerm_resource_group" "ai_lz" {
  name     = var.resource_group_name
  location = var.primary_location
  tags     = var.mandatory_tags
}

resource "azurerm_virtual_network" "ai_lz" {
  name                = "vnet-${var.workload_prefix}-01"
  location            = azurerm_resource_group.ai_lz.location
  resource_group_name = azurerm_resource_group.ai_lz.name
  address_space       = var.vnet_address_space
  tags                = var.mandatory_tags
}

resource "azurerm_subnet" "apim" {
  name                 = "snet-apim-gateway"
  resource_group_name  = azurerm_resource_group.ai_lz.name
  virtual_network_name = azurerm_virtual_network.ai_lz.name
  address_prefixes     = ["10.42.1.0/24"]

  delegation {
    name = "apim-delegation"
    service_delegation {
      name    = "Microsoft.Web/serverFarms"
      actions = ["Microsoft.Network/virtualNetworks/subnets/action"]
    }
  }
}

resource "azurerm_subnet" "private_endpoints" {
  name                              = "snet-private-endpoints"
  resource_group_name               = azurerm_resource_group.ai_lz.name
  virtual_network_name              = azurerm_virtual_network.ai_lz.name
  address_prefixes                  = ["10.42.2.0/24"]
  private_endpoint_network_policies = "Enabled"
}

resource "azurerm_private_dns_zone" "openai" {
  name                = "privatelink.openai.azure.com"
  resource_group_name = azurerm_resource_group.ai_lz.name
  tags                = var.mandatory_tags
}

resource "azurerm_private_dns_zone_virtual_network_link" "openai" {
  name                  = "dnslink-${var.workload_prefix}-openai"
  resource_group_name   = azurerm_resource_group.ai_lz.name
  private_dns_zone_name = azurerm_private_dns_zone.openai.name
  virtual_network_id    = azurerm_virtual_network.ai_lz.id
  tags                  = var.mandatory_tags
}
