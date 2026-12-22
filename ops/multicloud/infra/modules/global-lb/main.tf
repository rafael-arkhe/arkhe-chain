terraform {
  required_providers {
    cloudflare = { source = "cloudflare/cloudflare", version = "= 4.52.0" }
  }
}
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
    condition     = can(regex("^/[^\\s]+$", var.health_path)) && var.health_path != "/healthz"
    error_message = "health_path deve iniciar com '/', sem espaços, e apontar para endpoint de prontidão (não '/healthz')."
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
  default     = true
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
variable "enable_dnssec" {
  type        = bool
  default     = true
  description = "Quando true, ativa DNSSEC Anycast na zona Cloudflare."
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
  description = "Centro de custo FinOps associado ao balanceamento global Cloudflare."
  validation {
    condition     = length(trimspace(var.cost_center)) > 0
    error_message = "cost_center não pode ser vazio."
  }
}

variable "monthly_budget_usd" {
  type        = number
  default     = 200
  description = "Teto de orçamento mensal (USD) do roteamento global Cloudflare com validação fail-closed."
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

locals {
  finops_tags = merge(
    {
      environment = var.environment
      cost_center = var.cost_center
      managed_by  = "terraform"
      module      = "global-lb"
    },
    var.cost_tags,
  )
}

resource "cloudflare_load_balancer_monitor" "http" {
  account_id       = var.account_id
  type             = "https"
  port             = 443
  method           = "GET"
  path             = var.health_path
  expected_codes   = "200"
  interval         = 30
  timeout          = 5
  retries          = 2
  consecutive_down = 3
  consecutive_up   = 2
  allow_insecure   = false
  header {
    header = "Host"
    values = [var.hostname]
  }
}
resource "cloudflare_load_balancer_pool" "cloud" {
  for_each        = { aws = var.aws_origin, azure = var.azure_origin }
  account_id      = var.account_id
  name            = "arkhe-${each.key}"
  monitor         = cloudflare_load_balancer_monitor.http.id
  check_regions   = ["ENAM", "WEU"]
  minimum_origins = 1
  origins {
    name    = each.key
    address = each.value
    enabled = true
    header {
      header = "Host"
      values = [var.hostname]
    }
  }
}
resource "cloudflare_load_balancer" "data" {
  zone_id          = var.zone_id
  name             = var.hostname
  proxied          = true
  default_pool_ids = [cloudflare_load_balancer_pool.cloud["aws"].id, cloudflare_load_balancer_pool.cloud["azure"].id]
  fallback_pool_id = cloudflare_load_balancer_pool.cloud["azure"].id
  steering_policy  = var.active_active_reads ? var.steering_policy : "off"
  adaptive_routing {
    failover_across_pools = true
  }
  location_strategy {
    mode       = "pop"
    prefer_ecs = var.steering_policy == "geo" ? "geo" : "proximity"
  }
}
resource "cloudflare_record" "caa" {
  for_each = var.enable_caa_records ? toset(var.caa_issuers) : toset([])
  zone_id  = var.zone_id
  name     = var.hostname
  type     = "CAA"
  ttl      = 3600
  data {
    flags = "0"
    tag   = "issue"
    value = each.value
  }
}
resource "cloudflare_zone_dnssec" "this" {
  count   = var.enable_dnssec ? 1 : 0
  zone_id = var.zone_id
}
resource "cloudflare_ruleset" "cdn_cache" {
  count       = var.enable_cdn_cache_rules ? 1 : 0
  zone_id     = var.zone_id
  name        = "arkhe-cdn-cache-rules"
  description = "Regras declarativas de cache CDN alinhadas a ops/enterprise/Caddyfile (bypass fail-closed /api/* e cache imutável apenas /assets/*)."
  kind        = "zone"
  phase       = "http_request_cache_settings"

  rules {
    action      = "set_cache_settings"
    description = "Fallback fail-closed (eligible=false) para rotas fora de cdn_immutable_prefixes."
    enabled     = true
    expression  = format("(http.host eq %q)", var.hostname)
    action_parameters {
      cache = false
      browser_ttl {
        mode = "respect_origin"
      }
    }
  }

  rules {
    action      = "set_cache_settings"
    description = "Cache imutável (public, max-age=31536000, immutable) exclusivamente para prefixos versionados /assets/*."
    enabled     = true
    expression  = join(" or ", [for prefix in var.cdn_immutable_prefixes : format("(http.host eq %q and starts_with(http.request.uri.path, %q))", var.hostname, prefix)])
    action_parameters {
      cache = true
      edge_ttl {
        mode    = "override_origin"
        default = 31536000
      }
      browser_ttl {
        mode    = "override_origin"
        default = 31536000
      }
    }
  }

  rules {
    action      = "set_cache_settings"
    description = "Bypass fail-closed (no-store / eligible=false) para /api/* e caminhos dinâmicos sensíveis."
    enabled     = true
    expression  = join(" or ", [for prefix in var.cdn_bypass_paths : format("(http.host eq %q and (starts_with(http.request.uri.path, %q) or http.request.uri.path eq %q))", var.hostname, prefix, trimsuffix(prefix, "/"))])
    action_parameters {
      cache = false
      browser_ttl {
        mode = "respect_origin"
      }
    }
  }
}
output "cdn_cache_policy" {
  description = "Contrato declarativo de cache CDN e procedimento determinístico de purge por tag/prefixo."
  value = {
    enabled            = var.enable_cdn_cache_rules
    hostname           = var.hostname
    zone_id            = var.zone_id
    bypass_paths       = var.cdn_bypass_paths
    immutable_prefixes = var.cdn_immutable_prefixes
    purge_endpoint     = "https://api.cloudflare.com/client/v4/zones/${var.zone_id}/purge_cache"
    purge_prefixes     = [for prefix in var.cdn_immutable_prefixes : "${var.hostname}${prefix}"]
    purge_tags         = ["arkhe-assets", "arkhe-release"]
  }
}
output "cdn_cache_ruleset_id" {
  description = "ID do ruleset Cloudflare http_request_cache_settings quando enable_cdn_cache_rules=true."
  value       = var.enable_cdn_cache_rules ? cloudflare_ruleset.cdn_cache[0].id : null
}
output "dnssec_enabled" {
  description = "Indica se DNSSEC Anycast está habilitado na zona Cloudflare."
  value       = var.enable_dnssec && length(cloudflare_zone_dnssec.this) > 0
}
output "finops_budget" {
  description = "Contrato FinOps de alocação de custos e teto mensal do roteamento global Cloudflare."
  value = {
    provider             = "cloudflare"
    module               = "global-lb"
    environment          = var.environment
    cost_center          = var.cost_center
    monthly_budget_usd   = var.monthly_budget_usd
    alert_thresholds_pct = var.budget_alert_thresholds_pct
    budget_resource_id   = null
    budget_resource_name = "${var.hostname}-monthly-budget"
    tags                 = local.finops_tags
  }
}
# This is HTTP availability only; it must never be used as a writer election.
