resource "azurerm_api_management" "ai_gateway" {
  name                 = "apim-${var.workload_prefix}-gateway-01"
  location             = azurerm_resource_group.ai_lz.location
  resource_group_name  = azurerm_resource_group.ai_lz.name
  publisher_name       = var.apim_publisher_name
  publisher_email      = var.apim_publisher_email
  sku_name             = var.apim_sku_name
  virtual_network_type = "External"

  virtual_network_configuration {
    subnet_id = azurerm_subnet.apim.id
  }

  identity {
    type = "SystemAssigned"
  }

  tags = var.mandatory_tags
}

resource "azurerm_role_assignment" "apim_to_openai_primary" {
  scope                = azurerm_cognitive_account.openai_primary.id
  role_definition_name = "Cognitive Services OpenAI User"
  principal_id         = azurerm_api_management.ai_gateway.identity[0].principal_id
}

resource "azurerm_role_assignment" "apim_to_openai_secondary" {
  scope                = azurerm_cognitive_account.openai_secondary.id
  role_definition_name = "Cognitive Services OpenAI User"
  principal_id         = azurerm_api_management.ai_gateway.identity[0].principal_id
}

resource "azurerm_api_management_backend" "openai_primary" {
  name                = "aoai-primary-backend"
  resource_group_name = azurerm_resource_group.ai_lz.name
  api_management_name = azurerm_api_management.ai_gateway.name
  protocol            = "http"
  url                 = "${azurerm_cognitive_account.openai_primary.endpoint}openai"

  circuit_breaker_rule {
    name = "aoai-primary-breaker"
    failure_condition {
      count             = 3
      interval_duration = "PT1M"
      status_code_ranges {
        min = 429
        max = 599
      }
    }
    trip_duration = "PT2M"
  }
}

resource "azurerm_api_management_backend" "openai_secondary" {
  name                = "aoai-secondary-backend"
  resource_group_name = azurerm_resource_group.ai_lz.name
  api_management_name = azurerm_api_management.ai_gateway.name
  protocol            = "http"
  url                 = "${azurerm_cognitive_account.openai_secondary.endpoint}openai"
}

resource "azurerm_api_management_logger" "appinsights" {
  name                = "ai-gateway-appinsights-logger"
  api_management_name = azurerm_api_management.ai_gateway.name
  resource_group_name = azurerm_resource_group.ai_lz.name
  resource_id         = azurerm_application_insights.ai_lz.id

  application_insights {
    instrumentation_key = azurerm_application_insights.ai_lz.instrumentation_key
  }
}
