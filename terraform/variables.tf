variable "resource_group_name" {
  description = "Resource group name for the Azure Enterprise AI Landing Zone."
  type        = string
  default     = "rg-ai-lz-nonprod"
}

variable "primary_location" {
  description = "Primary Azure region for the AI Landing Zone."
  type        = string
  default     = "swedencentral"
}

variable "secondary_location" {
  description = "Secondary Azure region for active-passive Azure OpenAI circuit-breaker failover."
  type        = string
  default     = "eastus2"
}

variable "workload_prefix" {
  description = "Short naming prefix for landing zone resources."
  type        = string
  default     = "ailz"
}

variable "vnet_address_space" {
  description = "Private VNet CIDR block for the AI Landing Zone."
  type        = list(string)
  default     = ["10.42.0.0/16"]
}

variable "apim_publisher_name" {
  description = "Publisher display name for Azure API Management."
  type        = string
  default     = "Enterprise AI Platform"
}

variable "apim_publisher_email" {
  description = "Synthetic operations contact for APIM metadata."
  type        = string
  default     = "platform-ops@example.invalid"
}

variable "apim_sku_name" {
  description = "APIM SKU supporting VNet integration and AI Gateway policies."
  type        = string
  default     = "StandardV2_1"
}

variable "mandatory_tags" {
  description = "Mandatory FinOps, security, ISO/IEC 42001, and ITIL 4 governance tags."
  type        = map(string)
  default = {
    "cost-center"         = "cc-4100-ai-platform"
    "business-unit"       = "platform-engineering"
    "environment"         = "nonprod"
    "data-classification" = "internal"
    "ai-risk-tier"        = "tier-2-controlled"
    "itil-service-id"     = "srv-ai-gateway-001"
  }

  validation {
    condition = alltrue([
      contains(keys(var.mandatory_tags), "cost-center"),
      contains(keys(var.mandatory_tags), "business-unit"),
      contains(keys(var.mandatory_tags), "environment"),
      contains(keys(var.mandatory_tags), "data-classification"),
      contains(keys(var.mandatory_tags), "ai-risk-tier"),
      contains(keys(var.mandatory_tags), "itil-service-id"),
    ])
    error_message = "mandatory_tags must include cost-center, business-unit, environment, data-classification, ai-risk-tier, and itil-service-id."
  }
}
