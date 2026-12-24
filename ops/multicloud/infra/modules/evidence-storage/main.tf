terraform {
  required_providers {
    aws     = { source = "hashicorp/aws", version = "~> 5.0" }
    azurerm = { source = "hashicorp/azurerm", version = "~> 4.0" }
  }
}
variable "bucket_name" { type = string }
variable "storage_account_name" { type = string }
variable "resource_group_name" { type = string }
variable "location" { type = string }
variable "retention_days" {
  type    = number
  default = 30
  validation {
    condition     = var.retention_days >= 1 && var.retention_days <= 36500
    error_message = "retention_days must be between 1 and 36500."
  }
}

variable "environment" {
  type        = string
  default     = "dev"
  description = "Ambiente operacional para alocação de custos FinOps (dev, staging ou prod)."
  validation {
    condition     = contains(["dev", "staging", "prod"], var.environment)
    error_message = "environment deve ser 'dev', 'staging' ou 'prod'."
  }
}

variable "cost_center" {
  type        = string
  default     = "arkhe-platform"
  description = "Centro de custo FinOps associado ao armazenamento imutável de evidências."
  validation {
    condition     = length(trimspace(var.cost_center)) > 0
    error_message = "cost_center não pode ser vazio."
  }
}

variable "monthly_budget_usd" {
  type        = number
  default     = 300
  description = "Teto de orçamento mensal (USD) monitorado via AWS Budgets e Azure Consumption Budget para armazenamento de evidências."
  validation {
    condition     = var.monthly_budget_usd > 0
    error_message = "monthly_budget_usd deve ser estritamente maior que zero."
  }
}

variable "budget_alert_thresholds_pct" {
  type        = list(number)
  default     = [50, 80, 100]
  description = "Percentuais de consumo do orçamento mensal que disparam alertas FinOps."
  validation {
    condition     = length(var.budget_alert_thresholds_pct) > 0 && alltrue([for t in var.budget_alert_thresholds_pct : t > 0 && t <= 100])
    error_message = "budget_alert_thresholds_pct deve conter ao menos um percentual entre 1 e 100."
  }
}

variable "cost_tags" {
  type        = map(string)
  default     = {}
  description = "Tags adicionais de alocação de custo mescladas ao contrato padrão FinOps."
}

variable "budget_notification_emails" {
  type        = list(string)
  default     = ["finops@arkhe.local"]
  description = "Endereços de e-mail destinatários dos alertas do AWS Budgets e Azure Consumption Budget."
  validation {
    condition     = length(var.budget_notification_emails) > 0 && alltrue([for e in var.budget_notification_emails : can(regex("^[^@\\s]+@[^@\\s]+\\.[^@\\s]+$", e))])
    error_message = "budget_notification_emails deve conter ao menos um e-mail válido."
  }
}

variable "budget_start_date" {
  type        = string
  default     = "2026-01-01T00:00:00Z"
  description = "Data de início (primeiro dia do mês em RFC3339) do período de avaliação do Azure Consumption Budget."
  validation {
    condition     = can(regex("^[0-9]{4}-[0-9]{2}-01T00:00:00Z$", var.budget_start_date))
    error_message = "budget_start_date deve seguir o formato YYYY-MM-01T00:00:00Z."
  }
}

locals {
  finops_tags = merge(
    {
      environment = var.environment
      cost_center = var.cost_center
      managed_by  = "terraform"
      module      = "evidence-storage"
    },
    var.cost_tags,
  )
}

data "azurerm_resource_group" "this" {
  name = var.resource_group_name
}

resource "aws_s3_bucket" "evidence" {
  bucket              = var.bucket_name
  object_lock_enabled = true
  tags                = local.finops_tags
  lifecycle { prevent_destroy = true }
}
resource "aws_s3_bucket_versioning" "evidence" {
  bucket = aws_s3_bucket.evidence.id
  versioning_configuration { status = "Enabled" }
}
resource "aws_s3_bucket_server_side_encryption_configuration" "evidence" {
  bucket = aws_s3_bucket.evidence.id
  rule {
    apply_server_side_encryption_by_default { sse_algorithm = "AES256" }
  }
}
resource "aws_s3_bucket_public_access_block" "evidence" {
  bucket                  = aws_s3_bucket.evidence.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}
resource "aws_s3_bucket_policy" "tls" {
  bucket = aws_s3_bucket.evidence.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Deny", Principal = "*", Action = "s3:*"
      Resource  = [aws_s3_bucket.evidence.arn, "${aws_s3_bucket.evidence.arn}/*"]
      Condition = { Bool = { "aws:SecureTransport" = "false" } }
    }]
  })
}
resource "aws_s3_bucket_object_lock_configuration" "evidence" {
  bucket = aws_s3_bucket.evidence.id
  rule {
    default_retention {
      mode = "COMPLIANCE"
      days = var.retention_days
    }
  }
  depends_on = [aws_s3_bucket_versioning.evidence]
}
resource "azurerm_storage_account" "replica" {
  name                            = var.storage_account_name
  resource_group_name             = var.resource_group_name
  location                        = var.location
  account_tier                    = "Standard"
  account_replication_type        = "ZRS"
  min_tls_version                 = "TLS1_2"
  shared_access_key_enabled       = false
  default_to_oauth_authentication = true
  allow_nested_items_to_be_public = false
  tags                            = local.finops_tags
  blob_properties { versioning_enabled = true }
  lifecycle { prevent_destroy = true }
}
resource "azurerm_storage_container" "replica" {
  name                  = "evidence"
  storage_account_id    = azurerm_storage_account.replica.id
  container_access_type = "private"
}
resource "azurerm_storage_container_immutability_policy" "replica" {
  storage_container_resource_manager_id = azurerm_storage_container.replica.id
  immutability_period_in_days           = var.retention_days
  # Lock through the reviewed operational procedure after validating retention.
  # An unlocked policy can still be removed by an administrator: not production WORM.
  protected_append_writes_enabled = false
}

resource "aws_budgets_budget" "monthly" {
  name         = "${var.bucket_name}-monthly-budget"
  budget_type  = "COST"
  limit_amount = tostring(var.monthly_budget_usd)
  limit_unit   = "USD"
  time_unit    = "MONTHLY"

  cost_filter {
    name = "TagKeyValue"
    values = [
      format("user:cost_center$%s", var.cost_center),
      format("user:environment$%s", var.environment),
      format("user:module$%s", "evidence-storage"),
    ]
  }

  dynamic "notification" {
    for_each = toset([for t in var.budget_alert_thresholds_pct : tostring(t)])
    content {
      comparison_operator        = "GREATER_THAN"
      threshold                  = tonumber(notification.value)
      threshold_type             = "PERCENTAGE"
      notification_type          = "ACTUAL"
      subscriber_email_addresses = var.budget_notification_emails
    }
  }

  tags = local.finops_tags
}

resource "azurerm_consumption_budget_resource_group" "monthly" {
  name              = "${var.storage_account_name}-monthly-budget"
  resource_group_id = data.azurerm_resource_group.this.id
  amount            = var.monthly_budget_usd
  time_grain        = "Monthly"

  time_period {
    start_date = var.budget_start_date
  }

  filter {
    tag {
      name   = "cost_center"
      values = [var.cost_center]
    }
    tag {
      name   = "environment"
      values = [var.environment]
    }
    tag {
      name   = "module"
      values = ["evidence-storage"]
    }
  }

  dynamic "notification" {
    for_each = toset([for t in var.budget_alert_thresholds_pct : tostring(t)])
    content {
      enabled        = true
      threshold      = tonumber(notification.value)
      operator       = "GreaterThan"
      threshold_type = "Actual"
      contact_emails = var.budget_notification_emails
    }
  }
}

output "bucket" { value = aws_s3_bucket.evidence.id }
output "blob_url" { value = azurerm_storage_account.replica.primary_blob_endpoint }
output "finops_budget" {
  description = "Contrato FinOps de alocação de custos e orçamento mensal do armazenamento imutável de evidências."
  value = {
    provider                   = "multicloud"
    module                     = "evidence-storage"
    environment                = var.environment
    cost_center                = var.cost_center
    monthly_budget_usd         = var.monthly_budget_usd
    alert_thresholds_pct       = var.budget_alert_thresholds_pct
    budget_resource_id         = aws_budgets_budget.monthly.id
    budget_resource_name       = aws_budgets_budget.monthly.name
    aws_budget_resource_id     = aws_budgets_budget.monthly.id
    aws_budget_resource_name   = aws_budgets_budget.monthly.name
    azure_budget_resource_id   = azurerm_consumption_budget_resource_group.monthly.id
    azure_budget_resource_name = azurerm_consumption_budget_resource_group.monthly.name
    tags                       = local.finops_tags
  }
}
