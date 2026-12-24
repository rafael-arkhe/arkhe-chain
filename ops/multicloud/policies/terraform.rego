package terraform

import rego.v1

# Políticas declarativas OPA/Rego (Conftest) para módulos e ambientes Terraform multicloud.
# Cobrem criptografia e imutabilidade WORM, bloqueio de ingress 0.0.0.0/0 e tags FinOps obrigatórias.

as_array(x) := x if is_array(x)
as_array(x) := [x] if is_object(x)

forbidden_cidrs := {"0.0.0.0/0", "::/0"}

forbidden_azure_sources := {"0.0.0.0/0", "::/0", "*", "Internet"}

# --- 1. Criptografia e Imutabilidade WORM (AWS S3 / Azure Storage) ---

deny contains msg if {
	some name, bucket in input.resource.aws_s3_bucket
	not bucket.object_lock_enabled
	msg := sprintf("aws_s3_bucket.%s deve habilitar object_lock_enabled = true para imutabilidade WORM", [name])
}

deny contains msg if {
	some name, _ in input.resource.aws_s3_bucket
	not input.resource.aws_s3_bucket_server_side_encryption_configuration
	msg := sprintf("aws_s3_bucket.%s requer aws_s3_bucket_server_side_encryption_configuration com criptografia em repouso", [name])
}

deny contains msg if {
	some name, sse in input.resource.aws_s3_bucket_server_side_encryption_configuration
	some rule in as_array(sse.rule)
	alg := object.get(object.get(rule, "apply_server_side_encryption_by_default", {}), "sse_algorithm", "")
	not alg in {"AES256", "aws:kms"}
	msg := sprintf("aws_s3_bucket_server_side_encryption_configuration.%s deve usar sse_algorithm AES256 ou aws:kms (obtido: %q)", [name, alg])
}

deny contains msg if {
	some name, _ in input.resource.aws_s3_bucket
	not input.resource.aws_s3_bucket_object_lock_configuration
	msg := sprintf("aws_s3_bucket.%s requer aws_s3_bucket_object_lock_configuration em modo COMPLIANCE", [name])
}

deny contains msg if {
	some name, lock in input.resource.aws_s3_bucket_object_lock_configuration
	some rule in as_array(lock.rule)
	mode := object.get(object.get(rule, "default_retention", {}), "mode", "")
	mode != "COMPLIANCE"
	msg := sprintf("aws_s3_bucket_object_lock_configuration.%s deve usar default_retention.mode = COMPLIANCE (obtido: %q)", [name, mode])
}

deny contains msg if {
	some name, _ in input.resource.aws_s3_bucket
	not input.resource.aws_s3_bucket_public_access_block
	msg := sprintf("aws_s3_bucket.%s requer aws_s3_bucket_public_access_block para bloquear acesso público", [name])
}

deny contains msg if {
	some name, pab in input.resource.aws_s3_bucket_public_access_block
	some flag in ["block_public_acls", "block_public_policy", "ignore_public_acls", "restrict_public_buckets"]
	not object.get(pab, flag, false)
	msg := sprintf("aws_s3_bucket_public_access_block.%s deve definir %s = true", [name, flag])
}

deny contains msg if {
	some name, sa in input.resource.azurerm_storage_account
	object.get(sa, "min_tls_version", "") != "TLS1_2"
	msg := sprintf("azurerm_storage_account.%s deve exigir min_tls_version = \"TLS1_2\"", [name])
}

deny contains msg if {
	some name, sa in input.resource.azurerm_storage_account
	object.get(sa, "allow_nested_items_to_be_public", true) != false
	msg := sprintf("azurerm_storage_account.%s deve definir allow_nested_items_to_be_public = false", [name])
}

deny contains msg if {
	some name, sa in input.resource.azurerm_storage_account
	object.get(sa, "shared_access_key_enabled", true) != false
	msg := sprintf("azurerm_storage_account.%s deve desabilitar shared_access_key_enabled = false", [name])
}

deny contains msg if {
	some name, _ in input.resource.azurerm_storage_account
	not input.resource.azurerm_storage_container_immutability_policy
	msg := sprintf("azurerm_storage_account.%s requer azurerm_storage_container_immutability_policy para retenção WORM", [name])
}

# --- 2. Proibição de 0.0.0.0/0 e ::/0 em ingress de Security Groups / NSGs ---

has_forbidden_cidr(val) if {
	is_array(val)
	some cidr in val
	cidr in forbidden_cidrs
}

has_forbidden_cidr(val) if {
	is_string(val)
	some cidr in forbidden_cidrs
	contains(val, cidr)
}

deny contains msg if {
	some name, sg in input.resource.aws_security_group
	some rule in as_array(sg.ingress)
	has_forbidden_cidr(object.get(rule, "cidr_blocks", []))
	msg := sprintf("aws_security_group.%s não pode expor ingress aberto para 0.0.0.0/0 ou ::/0", [name])
}

deny contains msg if {
	some name, sg in input.resource.aws_security_group
	some rule in as_array(sg.ingress)
	has_forbidden_cidr(object.get(rule, "ipv6_cidr_blocks", []))
	msg := sprintf("aws_security_group.%s não pode expor ingress IPv6 aberto para ::/0", [name])
}

has_forbidden_azure_source(val) if {
	is_string(val)
	val in forbidden_azure_sources
}

has_forbidden_azure_source(val) if {
	is_array(val)
	some item in val
	item in forbidden_azure_sources
}

deny contains msg if {
	some name, nsg in input.resource.azurerm_network_security_group
	some rule in as_array(nsg.security_rule)
	lower(object.get(rule, "direction", "")) == "inbound"
	lower(object.get(rule, "access", "")) == "allow"
	has_forbidden_azure_source(object.get(rule, "source_address_prefix", ""))
	msg := sprintf("azurerm_network_security_group.%s regra %s não pode permitir tráfego Inbound de 0.0.0.0/0, *, ou Internet", [name, object.get(rule, "name", "<sem-nome>")])
}

deny contains msg if {
	some name, nsg in input.resource.azurerm_network_security_group
	some rule in as_array(nsg.security_rule)
	lower(object.get(rule, "direction", "")) == "inbound"
	lower(object.get(rule, "access", "")) == "allow"
	has_forbidden_azure_source(object.get(rule, "source_address_prefixes", []))
	msg := sprintf("azurerm_network_security_group.%s regra %s não pode permitir tráfego Inbound de 0.0.0.0/0, *, ou Internet", [name, object.get(rule, "name", "<sem-nome>")])
}

# --- 3. Tags FinOps obrigatórias (cost_center, environment e module) ---

finops_tagged_resource_types := {
	"aws_s3_bucket",
	"azurerm_storage_account",
	"azurerm_kubernetes_cluster",
	"aws_budgets_budget",
	"aws_flow_log",
	"aws_security_group",
	"aws_cloudwatch_log_group",
	"aws_iam_role",
	"azurerm_network_security_group",
	"azurerm_network_watcher_flow_log",
}

locals_has_finops_tags if {
	expr := input.locals.finops_tags
	is_string(expr)
	contains(expr, "cost_center")
	contains(expr, "environment")
	contains(expr, "module")
}

tags_valid(tags) if {
	is_object(tags)
	tags.cost_center
	tags.environment
	tags.module
}

tags_valid(tags) if {
	is_string(tags)
	contains(tags, "local.finops_tags")
	locals_has_finops_tags
}

deny contains msg if {
	expr := input.locals.finops_tags
	is_string(expr)
	not locals_has_finops_tags
	msg := "locals.finops_tags deve incluir as chaves obrigatórias cost_center, environment e module"
}

deny contains msg if {
	some rtype, resources in input.resource
	rtype in finops_tagged_resource_types
	some name, res in resources
	not tags_valid(object.get(res, "tags", null))
	msg := sprintf("%s.%s deve declarar tags FinOps contendo cost_center, environment e module", [rtype, name])
}

deny contains msg if {
	some rtype, resources in input.resource
	some name, res in resources
	tags := res.tags
	not tags_valid(tags)
	msg := sprintf("%s.%s declara tags sem as chaves obrigatórias cost_center, environment e module", [rtype, name])
}

# --- 4. Fail-closed em NSG Flow Logs Azure (sem desabilitação silenciosa por storage_account_id vazio) ---

flow_log_has_storage_precondition(res) if {
	some lc in as_array(object.get(res, "lifecycle", []))
	some pre in as_array(object.get(lc, "precondition", []))
	cond := object.get(pre, "condition", "")
	is_string(cond)
	contains(cond, "flow_logs_storage_account_id")
}

deny contains msg if {
	some name, fl in input.resource.azurerm_network_watcher_flow_log
	count_expr := object.get(fl, "count", "")
	is_string(count_expr)
	contains(count_expr, "flow_logs_storage_account_id")
	msg := sprintf("azurerm_network_watcher_flow_log.%s não pode condicionar count a flow_logs_storage_account_id (fail-open silencioso); use count = var.enable_flow_logs ? 1 : 0 com lifecycle.precondition", [name])
}

deny contains msg if {
	some name, fl in input.resource.azurerm_network_watcher_flow_log
	not flow_log_has_storage_precondition(fl)
	msg := sprintf("azurerm_network_watcher_flow_log.%s deve declarar lifecycle.precondition validando flow_logs_storage_account_id (fail-closed)", [name])
}
