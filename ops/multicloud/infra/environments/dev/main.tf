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
  type    = string
  default = ""
}
variable "azure_administrator_group_ids" { type = list(string) }
variable "azure_resource_group_name" { type = string }
variable "bucket_name" { type = string }
variable "storage_account_name" { type = string }

module "eks" {
  source                 = "../../modules/aws-eks"
  name                   = var.name
  kubernetes_version     = var.eks_version
  vpc_id                 = var.aws_vpc_id
  subnet_ids             = var.aws_subnet_ids
  public_subnet_cidrs    = var.aws_public_subnet_cidrs
  private_subnet_cidrs   = var.aws_private_subnet_cidrs
  data_subnet_cidrs      = var.aws_data_subnet_cidrs
  enable_flow_logs       = var.aws_enable_flow_logs
  administrator_role_arn = var.aws_administrator_role_arn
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
}
module "evidence" {
  source               = "../../modules/evidence-storage"
  bucket_name          = var.bucket_name
  storage_account_name = var.storage_account_name
  resource_group_name  = var.azure_resource_group_name
  location             = "westeurope"
}
output "eks_endpoint" { value = module.eks.endpoint }
output "eks_network_segmentation" { value = module.eks.network_segmentation }
output "eks_network_layer" { value = module.eks.network_layer }
output "aks_id" { value = module.aks.cluster_id }
output "aks_network_segmentation" { value = module.aks.network_segmentation }
output "aks_network_layer" { value = module.aks.network_layer }
output "evidence_blob_url" { value = module.evidence.blob_url }
