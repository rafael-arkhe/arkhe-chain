terraform {
  required_version = ">= 1.10, < 2.0"
  required_providers {
    aws = { source = "hashicorp/aws", version = "~> 5.0" }
  }
}
variable "name" { type = string }
variable "kubernetes_version" { type = string }
variable "vpc_id" { type = string }
variable "subnet_ids" { type = list(string) }
variable "administrator_role_arn" { type = string }

variable "public_subnet_cidrs" {
  type        = list(string)
  description = "CIDRs RFC1918 das sub-redes públicas (borda/ALB/NAT) em pelo menos duas AZs."
  default     = ["10.10.0.0/24", "10.10.1.0/24"]

  validation {
    condition = length(var.public_subnet_cidrs) >= 2 && alltrue([
      for c in var.public_subnet_cidrs : (
        can(cidrhost(c, 0)) &&
        can(regex("^(10\\.|172\\.(1[6-9]|2[0-9]|3[0-1])\\.|192\\.168\\.)", c)) &&
        tonumber(split("/", c)[1]) >= 16 &&
        tonumber(split("/", c)[1]) <= 28
      )
    ])
    error_message = "public_subnet_cidrs deve conter ao menos 2 CIDRs IPv4 RFC1918 válidos (/16 a /28)."
  }
}

variable "private_subnet_cidrs" {
  type        = list(string)
  description = "CIDRs RFC1918 das sub-redes privadas de workload (nós EKS) em pelo menos duas AZs."
  default     = ["10.10.16.0/20", "10.10.32.0/20"]

  validation {
    condition = length(var.private_subnet_cidrs) >= 2 && alltrue([
      for c in var.private_subnet_cidrs : (
        can(cidrhost(c, 0)) &&
        can(regex("^(10\\.|172\\.(1[6-9]|2[0-9]|3[0-1])\\.|192\\.168\\.)", c)) &&
        tonumber(split("/", c)[1]) >= 16 &&
        tonumber(split("/", c)[1]) <= 28
      )
    ])
    error_message = "private_subnet_cidrs deve conter ao menos 2 CIDRs IPv4 RFC1918 válidos (/16 a /28)."
  }
}

variable "data_subnet_cidrs" {
  type        = list(string)
  description = "CIDRs RFC1918 das sub-redes isoladas de dados (sem rota direta à internet) em pelo menos duas AZs."
  default     = ["10.10.64.0/24", "10.10.65.0/24"]

  validation {
    condition = length(var.data_subnet_cidrs) >= 2 && alltrue([
      for c in var.data_subnet_cidrs : (
        can(cidrhost(c, 0)) &&
        can(regex("^(10\\.|172\\.(1[6-9]|2[0-9]|3[0-1])\\.|192\\.168\\.)", c)) &&
        tonumber(split("/", c)[1]) >= 16 &&
        tonumber(split("/", c)[1]) <= 28
      )
    ])
    error_message = "data_subnet_cidrs deve conter ao menos 2 CIDRs IPv4 RFC1918 válidos (/16 a /28)."
  }

  validation {
    condition = length(var.data_subnet_cidrs) >= 2 && alltrue(flatten([
      for i, a in concat(var.public_subnet_cidrs, var.private_subnet_cidrs, var.data_subnet_cidrs) : [
        for j, b in concat(var.public_subnet_cidrs, var.private_subnet_cidrs, var.data_subnet_cidrs) : (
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
    error_message = "public_subnet_cidrs, private_subnet_cidrs e data_subnet_cidrs não podem se sobrepor."
  }
}

variable "enable_flow_logs" {
  type        = bool
  description = "Habilita VPC Flow Logs para auditoria de tráfego inter-planos."
  default     = true
}
module "eks" {
  source  = "terraform-aws-modules/eks/aws"
  version = "20.37.2"

  cluster_name                    = var.name
  cluster_version                 = var.kubernetes_version
  cluster_endpoint_public_access  = false
  cluster_endpoint_private_access = true
  vpc_id                          = var.vpc_id
  subnet_ids                      = var.subnet_ids
  enable_irsa                     = true
  access_entries = {
    operator = {
      principal_arn = var.administrator_role_arn
      policy_associations = {
        admin = {
          policy_arn   = "arn:aws:eks::aws:cluster-access-policy/AmazonEKSClusterAdminPolicy"
          access_scope = { type = "cluster" }
        }
      }
    }
  }
  eks_managed_node_groups = {
    arkhe = {
      instance_types = ["m6i.xlarge"]
      min_size       = 2
      max_size       = 10
      desired_size   = 3
    }
  }
}
output "cluster_name" { value = module.eks.cluster_name }
output "endpoint" { value = module.eks.cluster_endpoint }
output "private_subnet_cidrs" { value = var.private_subnet_cidrs }
output "data_subnet_cidrs" { value = var.data_subnet_cidrs }
output "enable_flow_logs" { value = var.enable_flow_logs }
output "network_segmentation" {
  value = {
    public_subnet_cidrs  = var.public_subnet_cidrs
    private_subnet_cidrs = var.private_subnet_cidrs
    data_subnet_cidrs    = var.data_subnet_cidrs
    enable_flow_logs     = var.enable_flow_logs
  }
}
