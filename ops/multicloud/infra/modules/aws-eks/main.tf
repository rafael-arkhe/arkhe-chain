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

variable "cilium_encryption_mode" {
  type        = string
  default     = "wireguard"
  description = "Modo de criptografia transparente nó-a-nó no Cilium eBPF."
  validation {
    condition     = contains(["wireguard", "ipsec"], var.cilium_encryption_mode)
    error_message = "cilium_encryption_mode deve ser 'wireguard' ou 'ipsec'."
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
  description = "Centro de custo FinOps associado aos recursos EKS."
  validation {
    condition     = length(trimspace(var.cost_center)) > 0
    error_message = "cost_center não pode ser vazio."
  }
}

variable "monthly_budget_usd" {
  type        = number
  default     = 1500
  description = "Teto de orçamento mensal (USD) monitorado via AWS Budgets."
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
  description = "Endereços de e-mail destinatários dos alertas do AWS Budgets."
  validation {
    condition     = length(var.budget_notification_emails) > 0 && alltrue([for e in var.budget_notification_emails : can(regex("^[^@\\s]+@[^@\\s]+\\.[^@\\s]+$", e))])
    error_message = "budget_notification_emails deve conter ao menos um e-mail válido."
  }
}

locals {
  finops_tags = merge(
    {
      environment = var.environment
      cost_center = var.cost_center
      managed_by  = "terraform"
      module      = "aws-eks"
    },
    var.cost_tags,
  )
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
      instance_types         = ["m6i.xlarge"]
      min_size               = 2
      max_size               = 10
      desired_size           = 3
      vpc_security_group_ids = [aws_security_group.workload_plane.id]
    }
  }
  tags = local.finops_tags
}

resource "aws_security_group" "workload_plane" {
  name        = "${var.name}-workload-plane-sg"
  description = "Segmentacao inter-planos: trafego autorizado da sub-rede publica para workloads privados EKS."
  vpc_id      = var.vpc_id

  ingress {
    description = "HTTPS da borda publica (ALB) para o plano de workloads privados"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = var.public_subnet_cidrs
  }

  egress {
    description = "Conexao do plano de workloads privados para o plano isolado de dados (PostgreSQL)"
    from_port   = 5432
    to_port     = 5432
    protocol    = "tcp"
    cidr_blocks = var.data_subnet_cidrs
  }

  egress {
    description = "Conexao do plano de workloads privados para o pooler PgBouncer no plano isolado de dados"
    from_port   = 6432
    to_port     = 6432
    protocol    = "tcp"
    cidr_blocks = var.data_subnet_cidrs
  }

  egress {
    description = "Comunicacao mTLS interna entre workloads privados"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = var.private_subnet_cidrs
  }

  tags = local.finops_tags
}

resource "aws_security_group" "data_plane" {
  name        = "${var.name}-data-plane-sg"
  description = "Segmentacao isolada do plano de dados: acesso restrito exclusivamente ao plano de workloads privados."
  vpc_id      = var.vpc_id

  ingress {
    description     = "PostgreSQL exclusivamente a partir do Security Group de workloads privados"
    from_port       = 5432
    to_port         = 5432
    protocol        = "tcp"
    security_groups = [aws_security_group.workload_plane.id]
  }

  ingress {
    description     = "PgBouncer exclusivamente a partir do Security Group de workloads privados"
    from_port       = 6432
    to_port         = 6432
    protocol        = "tcp"
    security_groups = [aws_security_group.workload_plane.id]
  }

  egress {
    description = "Replicacao intra-plano de dados sem rota de saida a internet"
    from_port   = 5432
    to_port     = 5432
    protocol    = "tcp"
    cidr_blocks = var.data_subnet_cidrs
  }

  tags = local.finops_tags
}

resource "aws_cloudwatch_log_group" "vpc_flow_logs" {
  count             = var.enable_flow_logs ? 1 : 0
  name              = "/aws/vpc/flow-logs/${var.name}"
  retention_in_days = 90
  tags              = local.finops_tags
}

resource "aws_iam_role" "vpc_flow_logs" {
  count = var.enable_flow_logs ? 1 : 0
  name  = "${var.name}-vpc-flow-logs-role"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect = "Allow"
        Principal = {
          Service = "vpc-flow-logs.amazonaws.com"
        }
        Action = "sts:AssumeRole"
      }
    ]
  })

  tags = local.finops_tags
}

resource "aws_iam_role_policy" "vpc_flow_logs" {
  count = var.enable_flow_logs ? 1 : 0
  name  = "${var.name}-vpc-flow-logs-policy"
  role  = aws_iam_role.vpc_flow_logs[0].id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect = "Allow"
        Action = [
          "logs:CreateLogStream",
          "logs:PutLogEvents",
          "logs:DescribeLogGroups",
          "logs:DescribeLogStreams",
        ]
        Resource = [
          aws_cloudwatch_log_group.vpc_flow_logs[0].arn,
          "${aws_cloudwatch_log_group.vpc_flow_logs[0].arn}:*",
        ]
      }
    ]
  })
}

resource "aws_flow_log" "this" {
  count                = var.enable_flow_logs ? 1 : 0
  vpc_id               = var.vpc_id
  traffic_type         = "ALL"
  log_destination_type = "cloud-watch-logs"
  log_destination      = aws_cloudwatch_log_group.vpc_flow_logs[0].arn
  iam_role_arn         = aws_iam_role.vpc_flow_logs[0].arn
  tags                 = local.finops_tags
}

resource "aws_budgets_budget" "monthly" {
  name         = "${var.name}-monthly-budget"
  budget_type  = "COST"
  limit_amount = tostring(var.monthly_budget_usd)
  limit_unit   = "USD"
  time_unit    = "MONTHLY"

  cost_filter {
    name = "TagKeyValue"
    values = [
      format("user:cost_center$%s", var.cost_center),
      format("user:environment$%s", var.environment),
      format("user:module$%s", "aws-eks"),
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

output "cluster_name" { value = module.eks.cluster_name }
output "endpoint" { value = module.eks.cluster_endpoint }
output "private_subnet_cidrs" { value = var.private_subnet_cidrs }
output "data_subnet_cidrs" { value = var.data_subnet_cidrs }
output "enable_flow_logs" { value = var.enable_flow_logs }
output "workload_security_group_id" { value = aws_security_group.workload_plane.id }
output "data_security_group_id" { value = aws_security_group.data_plane.id }
output "flow_log_id" { value = var.enable_flow_logs ? aws_flow_log.this[0].id : null }
output "network_segmentation" {
  value = {
    public_subnet_cidrs        = var.public_subnet_cidrs
    private_subnet_cidrs       = var.private_subnet_cidrs
    data_subnet_cidrs          = var.data_subnet_cidrs
    enable_flow_logs           = var.enable_flow_logs
    workload_security_group_id = aws_security_group.workload_plane.id
    data_security_group_id     = aws_security_group.data_plane.id
    flow_log_id                = var.enable_flow_logs ? aws_flow_log.this[0].id : null
  }
}
output "network_layer" {
  description = "Contrato da camada de rede eBPF/Cilium do cluster EKS."
  value = {
    cni                    = "cilium"
    vpc_id                 = var.vpc_id
    subnet_ids             = var.subnet_ids
    transparent_encryption = var.cilium_encryption_mode
    sidecarless            = true
  }
}

output "finops_budget" {
  description = "Contrato FinOps de alocação de custos e orçamento mensal do cluster EKS."
  value = {
    provider             = "aws"
    module               = "aws-eks"
    environment          = var.environment
    cost_center          = var.cost_center
    monthly_budget_usd   = var.monthly_budget_usd
    alert_thresholds_pct = var.budget_alert_thresholds_pct
    budget_resource_id   = aws_budgets_budget.monthly.id
    budget_resource_name = aws_budgets_budget.monthly.name
    tags                 = local.finops_tags
  }
}
