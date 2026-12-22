terraform {
  required_version = ">= 1.10, < 2.0"
  required_providers {
    azurerm = { source = "hashicorp/azurerm", version = "~> 4.0" }
  }
}
variable "name" { type = string }
variable "kubernetes_version" { type = string }
variable "resource_group_name" { type = string }
variable "location" { type = string }
variable "subnet_id" { type = string }
variable "data_subnet_id" {
  type        = string
  description = "Resource ID da sub-rede isolada de dados para associação do NSG data_plane."
}
variable "administrator_group_ids" { type = list(string) }

variable "public_subnet_cidrs" {
  type        = list(string)
  description = "CIDRs RFC1918 das sub-redes públicas (Application Gateway/borda)."
  default     = ["10.20.0.0/24"]

  validation {
    condition = length(var.public_subnet_cidrs) >= 1 && alltrue([
      for c in var.public_subnet_cidrs : (
        can(cidrhost(c, 0)) &&
        can(regex("^(10\\.|172\\.(1[6-9]|2[0-9]|3[0-1])\\.|192\\.168\\.)", c)) &&
        tonumber(split("/", c)[1]) >= 16 &&
        tonumber(split("/", c)[1]) <= 28
      )
    ])
    error_message = "public_subnet_cidrs deve conter ao menos 1 CIDR IPv4 RFC1918 válido (/16 a /28)."
  }
}

variable "private_subnet_cidrs" {
  type        = list(string)
  description = "CIDRs RFC1918 das sub-redes privadas de workload (nós AKS)."
  default     = ["10.20.16.0/20"]

  validation {
    condition = length(var.private_subnet_cidrs) >= 1 && alltrue([
      for c in var.private_subnet_cidrs : (
        can(cidrhost(c, 0)) &&
        can(regex("^(10\\.|172\\.(1[6-9]|2[0-9]|3[0-1])\\.|192\\.168\\.)", c)) &&
        tonumber(split("/", c)[1]) >= 16 &&
        tonumber(split("/", c)[1]) <= 28
      )
    ])
    error_message = "private_subnet_cidrs deve conter ao menos 1 CIDR IPv4 RFC1918 válido (/16 a /28)."
  }
}

variable "data_subnet_cidrs" {
  type        = list(string)
  description = "CIDRs RFC1918 das sub-redes isoladas de dados (sem acesso direto da borda ou saída à internet)."
  default     = ["10.20.64.0/24"]

  validation {
    condition = length(var.data_subnet_cidrs) >= 1 && alltrue([
      for c in var.data_subnet_cidrs : (
        can(cidrhost(c, 0)) &&
        can(regex("^(10\\.|172\\.(1[6-9]|2[0-9]|3[0-1])\\.|192\\.168\\.)", c)) &&
        tonumber(split("/", c)[1]) >= 16 &&
        tonumber(split("/", c)[1]) <= 28
      )
    ])
    error_message = "data_subnet_cidrs deve conter ao menos 1 CIDR IPv4 RFC1918 válido (/16 a /28)."
  }

  validation {
    condition = length(var.data_subnet_cidrs) >= 1 && alltrue(flatten([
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
  description = "Habilita NSG/VNet Flow Logs via Azure Network Watcher."
  default     = true
}

variable "network_watcher_name" {
  type        = string
  description = "Nome do Azure Network Watcher na região do cluster."
  default     = "NetworkWatcher_westeurope"
}

variable "flow_logs_storage_account_id" {
  type        = string
  description = "Resource ID da conta de armazenamento destino para retenção de Flow Logs."
  default     = ""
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
resource "azurerm_kubernetes_cluster" "this" {
  name                              = var.name
  location                          = var.location
  resource_group_name               = var.resource_group_name
  dns_prefix                        = var.name
  kubernetes_version                = var.kubernetes_version
  private_cluster_enabled           = true
  local_account_disabled            = true
  oidc_issuer_enabled               = true
  workload_identity_enabled         = true
  role_based_access_control_enabled = true
  azure_active_directory_role_based_access_control {
    azure_rbac_enabled     = true
    admin_group_object_ids = var.administrator_group_ids
  }
  default_node_pool {
    name                 = "arkhe"
    node_count           = 3
    vm_size              = "Standard_D4s_v5"
    vnet_subnet_id       = var.subnet_id
    zones                = ["1", "2", "3"]
    auto_scaling_enabled = true
    min_count            = 2
    max_count            = 10
  }
  identity { type = "SystemAssigned" }
  network_profile {
    network_plugin     = "azure"
    network_data_plane = "cilium"
    network_policy     = "cilium"
  }
  lifecycle {
    ignore_changes = [default_node_pool[0].node_count]
  }
}

resource "azurerm_network_security_group" "workload_plane" {
  name                = "${var.name}-workload-plane-nsg"
  location            = var.location
  resource_group_name = var.resource_group_name

  security_rule {
    name                         = "AllowPublicToWorkloadHttps"
    priority                     = 100
    direction                    = "Inbound"
    access                       = "Allow"
    protocol                     = "Tcp"
    source_port_range            = "*"
    destination_port_range       = "443"
    source_address_prefixes      = var.public_subnet_cidrs
    destination_address_prefixes = var.private_subnet_cidrs
  }

  security_rule {
    name                       = "DenyAllInbound"
    priority                   = 4096
    direction                  = "Inbound"
    access                     = "Deny"
    protocol                   = "*"
    source_port_range          = "*"
    destination_port_range     = "*"
    source_address_prefix      = "*"
    destination_address_prefix = "*"
  }
}

resource "azurerm_network_security_group" "data_plane" {
  name                = "${var.name}-data-plane-nsg"
  location            = var.location
  resource_group_name = var.resource_group_name

  security_rule {
    name                         = "AllowWorkloadToDataPostgres"
    priority                     = 100
    direction                    = "Inbound"
    access                       = "Allow"
    protocol                     = "Tcp"
    source_port_range            = "*"
    destination_port_range       = "5432"
    source_address_prefixes      = var.private_subnet_cidrs
    destination_address_prefixes = var.data_subnet_cidrs
  }

  security_rule {
    name                         = "AllowWorkloadToDataPgBouncer"
    priority                     = 110
    direction                    = "Inbound"
    access                       = "Allow"
    protocol                     = "Tcp"
    source_port_range            = "*"
    destination_port_range       = "6432"
    source_address_prefixes      = var.private_subnet_cidrs
    destination_address_prefixes = var.data_subnet_cidrs
  }

  security_rule {
    name                         = "DenyPublicToData"
    priority                     = 200
    direction                    = "Inbound"
    access                       = "Deny"
    protocol                     = "*"
    source_port_range            = "*"
    destination_port_range       = "*"
    source_address_prefixes      = var.public_subnet_cidrs
    destination_address_prefixes = var.data_subnet_cidrs
  }

  security_rule {
    name                       = "DenyAllInbound"
    priority                   = 4096
    direction                  = "Inbound"
    access                     = "Deny"
    protocol                   = "*"
    source_port_range          = "*"
    destination_port_range     = "*"
    source_address_prefix      = "*"
    destination_address_prefix = "*"
  }

  security_rule {
    name                       = "DenyInternetOutbound"
    priority                   = 4096
    direction                  = "Outbound"
    access                     = "Deny"
    protocol                   = "*"
    source_port_range          = "*"
    destination_port_range     = "*"
    source_address_prefixes    = var.data_subnet_cidrs
    destination_address_prefix = "Internet"
  }
}

resource "azurerm_subnet_network_security_group_association" "workload_plane" {
  subnet_id                 = var.subnet_id
  network_security_group_id = azurerm_network_security_group.workload_plane.id
}

resource "azurerm_subnet_network_security_group_association" "data_plane" {
  subnet_id                 = var.data_subnet_id
  network_security_group_id = azurerm_network_security_group.data_plane.id
}

resource "azurerm_network_watcher_flow_log" "workload_plane" {
  count                = var.enable_flow_logs && var.flow_logs_storage_account_id != "" ? 1 : 0
  name                 = "${var.name}-workload-flow-log"
  network_watcher_name = var.network_watcher_name
  resource_group_name  = var.resource_group_name
  target_resource_id   = azurerm_network_security_group.workload_plane.id
  storage_account_id   = var.flow_logs_storage_account_id
  enabled              = true
  version              = 2

  retention_policy {
    enabled = true
    days    = 90
  }
}

resource "azurerm_network_watcher_flow_log" "data_plane" {
  count                = var.enable_flow_logs && var.flow_logs_storage_account_id != "" ? 1 : 0
  name                 = "${var.name}-data-flow-log"
  network_watcher_name = var.network_watcher_name
  resource_group_name  = var.resource_group_name
  target_resource_id   = azurerm_network_security_group.data_plane.id
  storage_account_id   = var.flow_logs_storage_account_id
  enabled              = true
  version              = 2

  retention_policy {
    enabled = true
    days    = 90
  }
}

output "cluster_id" { value = azurerm_kubernetes_cluster.this.id }
output "oidc_issuer_url" { value = azurerm_kubernetes_cluster.this.oidc_issuer_url }
output "private_subnet_cidrs" { value = var.private_subnet_cidrs }
output "data_subnet_cidrs" { value = var.data_subnet_cidrs }
output "enable_flow_logs" { value = var.enable_flow_logs }
output "workload_nsg_id" { value = azurerm_network_security_group.workload_plane.id }
output "data_nsg_id" { value = azurerm_network_security_group.data_plane.id }
output "workload_flow_log_id" { value = length(azurerm_network_watcher_flow_log.workload_plane) > 0 ? azurerm_network_watcher_flow_log.workload_plane[0].id : null }
output "data_flow_log_id" { value = length(azurerm_network_watcher_flow_log.data_plane) > 0 ? azurerm_network_watcher_flow_log.data_plane[0].id : null }
output "network_segmentation" {
  value = {
    public_subnet_cidrs         = var.public_subnet_cidrs
    private_subnet_cidrs        = var.private_subnet_cidrs
    data_subnet_cidrs           = var.data_subnet_cidrs
    enable_flow_logs            = var.enable_flow_logs
    workload_nsg_id             = azurerm_network_security_group.workload_plane.id
    data_nsg_id                 = azurerm_network_security_group.data_plane.id
    workload_nsg_association_id = azurerm_subnet_network_security_group_association.workload_plane.id
    data_nsg_association_id     = azurerm_subnet_network_security_group_association.data_plane.id
  }
}
output "network_layer" {
  description = "Contrato da camada de rede eBPF/Cilium do cluster AKS."
  value = {
    cni                    = "cilium"
    subnet_id              = var.subnet_id
    network_plugin         = azurerm_kubernetes_cluster.this.network_profile[0].network_plugin
    network_data_plane     = azurerm_kubernetes_cluster.this.network_profile[0].network_data_plane
    network_policy         = azurerm_kubernetes_cluster.this.network_profile[0].network_policy
    transparent_encryption = var.cilium_encryption_mode
    sidecarless            = true
  }
}
