terraform {
  required_version = ">= 1.10, < 2.0"
  required_providers {
    cloudflare = { source = "cloudflare/cloudflare", version = "= 4.52.0" }
  }
}
provider "cloudflare" {}
variable "account_id" { type = string }
variable "zone_id" { type = string }
variable "hostname" { type = string }
variable "aws_origin" { type = string }
variable "azure_origin" { type = string }
variable "active_active_reads" {
  type    = bool
  default = true
}
variable "health_path" {
  type        = string
  default     = "/readyz"
  description = "Caminho HTTP de prontidão (readiness) sondado pelo monitor Cloudflare."
  validation {
    condition     = startswith(var.health_path, "/") && var.health_path != "/healthz"
    error_message = "health_path deve iniciar com '/' e apontar para endpoint de prontidão (não '/healthz')."
  }
}
variable "steering_policy" {
  type        = string
  default     = "dynamic_latency"
  description = "Política de direcionamento de tráfego ativa quando active_active_reads=true."
  validation {
    condition     = contains(["dynamic_latency", "geo"], var.steering_policy)
    error_message = "steering_policy deve ser 'dynamic_latency' ou 'geo'."
  }
}
variable "enable_caa_records" {
  type        = bool
  default     = false
  description = "Quando true, cria registros DNS CAA restringindo autoridades certificadoras autorizadas."
}
variable "caa_issuers" {
  type        = list(string)
  default     = ["letsencrypt.org", "pki.goog"]
  description = "Lista de autoridades certificadoras permitidas nos registros DNS CAA quando enable_caa_records=true."
  validation {
    condition     = length(var.caa_issuers) > 0 && alltrue([for issuer in var.caa_issuers : length(trimspace(issuer)) > 0])
    error_message = "caa_issuers deve conter ao menos um emissor não vazio."
  }
}
module "routing" {
  source              = "../../modules/global-lb"
  account_id          = var.account_id
  zone_id             = var.zone_id
  hostname            = var.hostname
  aws_origin          = var.aws_origin
  azure_origin        = var.azure_origin
  active_active_reads = var.active_active_reads
  health_path         = var.health_path
  steering_policy     = var.steering_policy
  enable_caa_records  = var.enable_caa_records
  caa_issuers         = var.caa_issuers
}
