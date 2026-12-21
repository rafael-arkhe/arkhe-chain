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
variable "enable_cdn_cache_rules" {
  type        = bool
  default     = true
  description = "Quando true, cria ruleset Cloudflare http_request_cache_settings com bypass fail-closed para /api/* e cache imutável apenas para /assets/*."
}
variable "cdn_bypass_paths" {
  type        = list(string)
  default     = ["/api/"]
  description = "Prefixos de caminho com bypass obrigatório de cache (no-store / eligible=false), alinhados a ops/enterprise/Caddyfile."
  validation {
    condition     = length(var.cdn_bypass_paths) > 0 && contains(var.cdn_bypass_paths, "/api/") && alltrue([for p in var.cdn_bypass_paths : startswith(p, "/") && !can(regex("\\s", p))])
    error_message = "cdn_bypass_paths deve conter '/api/' e apenas prefixos iniciados por '/' sem espaços."
  }
}
variable "cdn_immutable_prefixes" {
  type        = list(string)
  default     = ["/assets/"]
  description = "Prefixos de ativos estáticos imutáveis elegíveis a cache de borda (max-age=31536000, immutable), alinhados a ops/enterprise/Caddyfile."
  validation {
    condition     = length(var.cdn_immutable_prefixes) > 0 && alltrue([for p in var.cdn_immutable_prefixes : startswith(p, "/") && !startswith(p, "/api") && !can(regex("\\s", p))])
    error_message = "cdn_immutable_prefixes deve conter ao menos um prefixo iniciado por '/', sem espaços e nunca sobreposto a '/api'."
  }
}
module "routing" {
  source                 = "../../modules/global-lb"
  account_id             = var.account_id
  zone_id                = var.zone_id
  hostname               = var.hostname
  aws_origin             = var.aws_origin
  azure_origin           = var.azure_origin
  active_active_reads    = var.active_active_reads
  health_path            = var.health_path
  steering_policy        = var.steering_policy
  enable_caa_records     = var.enable_caa_records
  caa_issuers            = var.caa_issuers
  enable_cdn_cache_rules = var.enable_cdn_cache_rules
  cdn_bypass_paths       = var.cdn_bypass_paths
  cdn_immutable_prefixes = var.cdn_immutable_prefixes
}
output "cdn_cache_policy" {
  description = "Contrato declarativo de cache CDN e procedimento determinístico de purge por tag/prefixo."
  value       = module.routing.cdn_cache_policy
}
output "cdn_cache_ruleset_id" {
  description = "ID do ruleset Cloudflare http_request_cache_settings quando enable_cdn_cache_rules=true."
  value       = module.routing.cdn_cache_ruleset_id
}
