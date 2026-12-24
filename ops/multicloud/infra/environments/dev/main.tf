terraform {
  required_version = ">= 1.10, < 2.0"
  required_providers {
    aws     = { source = "hashicorp/aws", version = "~> 5.0" }
    azurerm = { source = "hashicorp/azurerm", version = "~> 4.0" }
  }
}
provider "aws" { region = "us-east-1" }
provider "azurerm" {
  features {}
}

variable "name" { type = string }
variable "eks_version" { type = string }
variable "aks_version" { type = string }
variable "aws_vpc_id" { type = string }
variable "aws_subnet_ids" { type = list(string) }
variable "aws_public_subnet_cidrs" {
  type        = list(string)
  description = "CIDRs RFC1918 das sub-redes públicas AWS (borda/ALB/NAT)."
  default     = ["10.10.0.0/24", "10.10.1.0/24"]

  validation {
    condition = length(var.aws_public_subnet_cidrs) >= 2 && alltrue([
      for c in var.aws_public_subnet_cidrs : (
        can(cidrhost(c, 0)) &&
        can(regex("^(10\\.|172\\.(1[6-9]|2[0-9]|3[0-1])\\.|192\\.168\\.)", c)) &&
        tonumber(split("/", c)[1]) >= 16 &&
        tonumber(split("/", c)[1]) <= 28
      )
    ])
    error_message = "aws_public_subnet_cidrs deve conter ao menos 2 CIDRs RFC1918 válidos (/16 a /28)."
  }
}
variable "aws_private_subnet_cidrs" {
  type        = list(string)
  description = "CIDRs RFC1918 das sub-redes privadas de workload EKS."
  default     = ["10.10.16.0/20", "10.10.32.0/20"]

  validation {
    condition = length(var.aws_private_subnet_cidrs) >= 2 && alltrue([
      for c in var.aws_private_subnet_cidrs : (
        can(cidrhost(c, 0)) &&
        can(regex("^(10\\.|172\\.(1[6-9]|2[0-9]|3[0-1])\\.|192\\.168\\.)", c)) &&
        tonumber(split("/", c)[1]) >= 16 &&
        tonumber(split("/", c)[1]) <= 28
      )
    ])
    error_message = "aws_private_subnet_cidrs deve conter ao menos 2 CIDRs RFC1918 válidos (/16 a /28)."
  }
}
variable "aws_data_subnet_cidrs" {
  type        = list(string)
  description = "CIDRs RFC1918 das sub-redes isoladas de dados AWS."
  default     = ["10.10.64.0/24", "10.10.65.0/24"]

  validation {
    condition = length(var.aws_data_subnet_cidrs) >= 2 && alltrue([
      for c in var.aws_data_subnet_cidrs : (
        can(cidrhost(c, 0)) &&
        can(regex("^(10\\.|172\\.(1[6-9]|2[0-9]|3[0-1])\\.|192\\.168\\.)", c)) &&
        tonumber(split("/", c)[1]) >= 16 &&
        tonumber(split("/", c)[1]) <= 28
      )
    ])
    error_message = "aws_data_subnet_cidrs deve conter ao menos 2 CIDRs RFC1918 válidos (/16 a /28)."
  }

  validation {
    condition = length(var.aws_data_subnet_cidrs) >= 2 && alltrue(flatten([
      for i, a in concat(var.aws_public_subnet_cidrs, var.aws_private_subnet_cidrs, var.aws_data_subnet_cidrs) : [
        for j, b in concat(var.aws_public_subnet_cidrs, var.aws_private_subnet_cidrs, var.aws_data_subnet_cidrs) : (
          i >= j || (
            tonumber(split(".", cidrhost(a, -1))[0]) * 16777216 +
            tonumber(split(".", cidrhost(a, -1))[1]) * 65536 +
            tonumber(split(".", cidrhost(a, -1))[2]) * 256 +
            tonumber(split(".", cidrhost(a, -1))[3])
            ) < (
            tonumber(split(".", cidrhost(b, 0))[0]) * 16777216 +
            tonumber(split(".", cidrhost(b, 0))[1]) * 65536 +
            tonumber(split(".", cidrhost(b, 0))[2]) * 256 +
            tonumber(split(".", cidrhost(b, 0))[3])
            ) || (
            tonumber(split(".", cidrhost(b, -1))[0]) * 16777216 +
            tonumber(split(".", cidrhost(b, -1))[1]) * 65536 +
            tonumber(split(".", cidrhost(b, -1))[2]) * 256 +
            tonumber(split(".", cidrhost(b, -1))[3])
            ) < (
            tonumber(split(".", cidrhost(a, 0))[0]) * 16777216 +
            tonumber(split(".", cidrhost(a, 0))[1]) * 65536 +
            tonumber(split(".", cidrhost(a, 0))[2]) * 256 +
            tonumber(split(".", cidrhost(a, 0))[3])
          )
        )
      ]
    ]))
    error_message = "CIDRs públicos, privados e de dados AWS não podem se sobrepor."
  }
}
variable "aws_enable_flow_logs" {
  type    = bool
  default = true
}
variable "aws_administrator_role_arn" { type = string }
variable "azure_subnet_id" { type = string }
variable "azure_data_subnet_id" {
  type        = string
  description = "Resource ID da sub-rede isolada de dados Azure para associação do NSG data_plane."
}
variable "azure_public_subnet_cidrs" {
  type        = list(string)
  description = "CIDRs RFC1918 das sub-redes públicas Azure (borda/Application Gateway)."
  default     = ["10.20.0.0/24"]

  validation {
    condition = length(var.azure_public_subnet_cidrs) >= 1 && alltrue([
      for c in var.azure_public_subnet_cidrs : (
        can(cidrhost(c, 0)) &&
        can(regex("^(10\\.|172\\.(1[6-9]|2[0-9]|3[0-1])\\.|192\\.168\\.)", c)) &&
        tonumber(split("/", c)[1]) >= 16 &&
        tonumber(split("/", c)[1]) <= 28
      )
    ])
    error_message = "azure_public_subnet_cidrs deve conter ao menos 1 CIDR RFC1918 válido (/16 a /28)."
  }
}
variable "azure_private_subnet_cidrs" {
  type        = list(string)
  description = "CIDRs RFC1918 das sub-redes privadas de workload AKS."
  default     = ["10.20.16.0/20"]

  validation {
    condition = length(var.azure_private_subnet_cidrs) >= 1 && alltrue([
      for c in var.azure_private_subnet_cidrs : (
        can(cidrhost(c, 0)) &&
        can(regex("^(10\\.|172\\.(1[6-9]|2[0-9]|3[0-1])\\.|192\\.168\\.)", c)) &&
        tonumber(split("/", c)[1]) >= 16 &&
        tonumber(split("/", c)[1]) <= 28
      )
    ])
    error_message = "azure_private_subnet_cidrs deve conter ao menos 1 CIDR RFC1918 válido (/16 a /28)."
  }
}
variable "azure_data_subnet_cidrs" {
  type        = list(string)
  description = "CIDRs RFC1918 das sub-redes isoladas de dados Azure."
  default     = ["10.20.64.0/24"]

  validation {
    condition = length(var.azure_data_subnet_cidrs) >= 1 && alltrue([
      for c in var.azure_data_subnet_cidrs : (
        can(cidrhost(c, 0)) &&
        can(regex("^(10\\.|172\\.(1[6-9]|2[0-9]|3[0-1])\\.|192\\.168\\.)", c)) &&
        tonumber(split("/", c)[1]) >= 16 &&
        tonumber(split("/", c)[1]) <= 28
      )
    ])
    error_message = "azure_data_subnet_cidrs deve conter ao menos 1 CIDR RFC1918 válido (/16 a /28)."
  }

  validation {
    condition = length(var.azure_data_subnet_cidrs) >= 1 && alltrue(flatten([
      for i, a in concat(var.azure_public_subnet_cidrs, var.azure_private_subnet_cidrs, var.azure_data_subnet_cidrs) : [
        for j, b in concat(var.azure_public_subnet_cidrs, var.azure_private_subnet_cidrs, var.azure_data_subnet_cidrs) : (
          i >= j || (
            tonumber(split(".", cidrhost(a, -1))[0]) * 16777216 +
            tonumber(split(".", cidrhost(a, -1))[1]) * 65536 +
            tonumber(split(".", cidrhost(a, -1))[2]) * 256 +
            tonumber(split(".", cidrhost(a, -1))[3])
            ) < (
            tonumber(split(".", cidrhost(b, 0))[0]) * 16777216 +
            tonumber(split(".", cidrhost(b, 0))[1]) * 65536 +
            tonumber(split(".", cidrhost(b, 0))[2]) * 256 +
            tonumber(split(".", cidrhost(b, 0))[3])
            ) || (
            tonumber(split(".", cidrhost(b, -1))[0]) * 16777216 +
            tonumber(split(".", cidrhost(b, -1))[1]) * 65536 +
            tonumber(split(".", cidrhost(b, -1))[2]) * 256 +
            tonumber(split(".", cidrhost(b, -1))[3])
            ) < (
            tonumber(split(".", cidrhost(a, 0))[0]) * 16777216 +
            tonumber(split(".", cidrhost(a, 0))[1]) * 65536 +
            tonumber(split(".", cidrhost(a, 0))[2]) * 256 +
            tonumber(split(".", cidrhost(a, 0))[3])
          )
        )
      ]
    ]))
    error_message = "CIDRs públicos, privados e de dados Azure não podem se sobrepor."
  }
}
variable "azure_enable_flow_logs" {
  type    = bool
  default = true
}
variable "azure_network_watcher_name" {
  type    = string
  default = "NetworkWatcher_westeurope"
}
variable "azure_flow_logs_storage_account_id" {
  type        = string
  description = "Resource ID ARM da conta de armazenamento destino para retenção de NSG Flow Logs Azure (obrigatório quando azure_enable_flow_logs = true)."

  validation {
    condition = (
      (!var.azure_enable_flow_logs && var.azure_flow_logs_storage_account_id == "") ||
      (
        can(regex("^/subscriptions/[^/]+/resourceGroups/[^/]+/providers/Microsoft\\.Storage/storageAccounts/[a-z0-9]{3,24}$", var.azure_flow_logs_storage_account_id)) &&
        !can(regex("(?i)(placeholder|changeme|example|replace-me|todo|<|>)", var.azure_flow_logs_storage_account_id))
      )
    )
    error_message = "azure_flow_logs_storage_account_id deve ser um ARM Resource ID válido de Microsoft.Storage/storageAccounts sem placeholders sempre que azure_enable_flow_logs = true."
  }
}
variable "azure_administrator_group_ids" { type = list(string) }
variable "azure_resource_group_name" { type = string }
variable "bucket_name" { type = string }
variable "storage_account_name" { type = string }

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
  description = "Centro de custo FinOps propagado aos módulos EKS, AKS e evidence-storage."
  validation {
    condition     = length(trimspace(var.cost_center)) > 0
    error_message = "cost_center não pode ser vazio."
  }
}

variable "cost_tags" {
  type        = map(string)
  default     = {}
  description = "Tags adicionais de alocação de custo propagadas aos módulos do ambiente dev."
}

variable "budget_alert_thresholds_pct" {
  type        = list(number)
  default     = [50, 80, 100]
  description = "Percentuais de alerta de orçamento propagados aos módulos do ambiente dev."
  validation {
    condition     = length(var.budget_alert_thresholds_pct) > 0 && alltrue([for t in var.budget_alert_thresholds_pct : t > 0 && t <= 100])
    error_message = "budget_alert_thresholds_pct deve conter ao menos um percentual entre 1 e 100."
  }
}

variable "budget_notification_emails" {
  type        = list(string)
  default     = ["finops@arkhe.local"]
  description = "Endereços de e-mail FinOps para alertas de orçamento nos provedores AWS e Azure."
  validation {
    condition     = length(var.budget_notification_emails) > 0 && alltrue([for e in var.budget_notification_emails : can(regex("^[^@\\s]+@[^@\\s]+\\.[^@\\s]+$", e))])
    error_message = "budget_notification_emails deve conter ao menos um e-mail válido."
  }
}

variable "eks_monthly_budget_usd" {
  type        = number
  default     = 1500
  description = "Teto de orçamento mensal (USD) do módulo aws-eks."
  validation {
    condition     = var.eks_monthly_budget_usd > 0
    error_message = "eks_monthly_budget_usd deve ser estritamente maior que zero."
  }
}

variable "aks_monthly_budget_usd" {
  type        = number
  default     = 1500
  description = "Teto de orçamento mensal (USD) do módulo azure-aks."
  validation {
    condition     = var.aks_monthly_budget_usd > 0
    error_message = "aks_monthly_budget_usd deve ser estritamente maior que zero."
  }
}

variable "evidence_monthly_budget_usd" {
  type        = number
  default     = 300
  description = "Teto de orçamento mensal (USD) do módulo evidence-storage."
  validation {
    condition     = var.evidence_monthly_budget_usd > 0
    error_message = "evidence_monthly_budget_usd deve ser estritamente maior que zero."
  }
}

module "eks" {
  source                      = "../../modules/aws-eks"
  name                        = var.name
  kubernetes_version          = var.eks_version
  vpc_id                      = var.aws_vpc_id
  subnet_ids                  = var.aws_subnet_ids
  public_subnet_cidrs         = var.aws_public_subnet_cidrs
  private_subnet_cidrs        = var.aws_private_subnet_cidrs
  data_subnet_cidrs           = var.aws_data_subnet_cidrs
  enable_flow_logs            = var.aws_enable_flow_logs
  administrator_role_arn      = var.aws_administrator_role_arn
  environment                 = var.environment
  cost_center                 = var.cost_center
  cost_tags                   = var.cost_tags
  monthly_budget_usd          = var.eks_monthly_budget_usd
  budget_alert_thresholds_pct = var.budget_alert_thresholds_pct
  budget_notification_emails  = var.budget_notification_emails
}
module "aks" {
  source                       = "../../modules/azure-aks"
  name                         = var.name
  kubernetes_version           = var.aks_version
  resource_group_name          = var.azure_resource_group_name
  location                     = "westeurope"
  subnet_id                    = var.azure_subnet_id
  data_subnet_id               = var.azure_data_subnet_id
  public_subnet_cidrs          = var.azure_public_subnet_cidrs
  private_subnet_cidrs         = var.azure_private_subnet_cidrs
  data_subnet_cidrs            = var.azure_data_subnet_cidrs
  enable_flow_logs             = var.azure_enable_flow_logs
  network_watcher_name         = var.azure_network_watcher_name
  flow_logs_storage_account_id = var.azure_flow_logs_storage_account_id
  administrator_group_ids      = var.azure_administrator_group_ids
  environment                  = var.environment
  cost_center                  = var.cost_center
  cost_tags                    = var.cost_tags
  monthly_budget_usd           = var.aks_monthly_budget_usd
  budget_alert_thresholds_pct  = var.budget_alert_thresholds_pct
  budget_notification_emails   = var.budget_notification_emails
}
module "evidence" {
  source                      = "../../modules/evidence-storage"
  bucket_name                 = var.bucket_name
  storage_account_name        = var.storage_account_name
  resource_group_name         = var.azure_resource_group_name
  location                    = "westeurope"
  environment                 = var.environment
  cost_center                 = var.cost_center
  cost_tags                   = var.cost_tags
  monthly_budget_usd          = var.evidence_monthly_budget_usd
  budget_alert_thresholds_pct = var.budget_alert_thresholds_pct
  budget_notification_emails  = var.budget_notification_emails
}
output "eks_endpoint" { value = module.eks.endpoint }
output "eks_network_segmentation" { value = module.eks.network_segmentation }
output "eks_network_layer" { value = module.eks.network_layer }
output "eks_finops_budget" { value = module.eks.finops_budget }
output "aks_id" { value = module.aks.cluster_id }
output "aks_network_segmentation" { value = module.aks.network_segmentation }
output "aks_network_layer" { value = module.aks.network_layer }
output "aks_finops_budget" { value = module.aks.finops_budget }
output "evidence_blob_url" { value = module.evidence.blob_url }
output "evidence_finops_budget" { value = module.evidence.finops_budget }
