terraform {
  required_version = ">= 1.6.0"
  required_providers {
    azurerm = {
      source  = "hashicorp/azurerm"
      version = "~> 3.100"
    }
    random = {
      source  = "hashicorp/random"
      version = "~> 3.6"
    }
  }
}

provider "azurerm" {
  features {}
}

variable "location" {
  type    = string
  default = "eastus"
}

variable "name_prefix" {
  type    = string
  default = "axiomledger-test"
}

variable "allowed_cidr" {
  type        = string
  description = "Your corporate VPN or workstation CIDR allowed to reach ledgerd (e.g. 203.0.113.10/32)."
}

variable "human_root_pubkey" {
  type        = string
  description = "64-char hex Ed25519 public key for HUMAN_ROOT_KEY."
}

variable "admin_ssh_public_key" {
  type        = string
  description = "SSH public key for VM login."
}

variable "release_url" {
  type    = string
  default = "https://github.com/oakplume/axiumledger/releases/download/latest/axiomledger-linux-x86_64.tar.gz"
}

resource "random_string" "suffix" {
  length  = 6
  special = false
  upper   = false
}

resource "azurerm_resource_group" "main" {
  name     = "${var.name_prefix}-rg"
  location = var.location
}

resource "azurerm_virtual_network" "main" {
  name                = "${var.name_prefix}-vnet"
  address_space       = ["10.43.0.0/16"]
  location            = azurerm_resource_group.main.location
  resource_group_name = azurerm_resource_group.main.name
}

resource "azurerm_subnet" "main" {
  name                 = "default"
  resource_group_name  = azurerm_resource_group.main.name
  virtual_network_name = azurerm_virtual_network.main.name
  address_prefixes     = ["10.43.1.0/24"]
}

resource "azurerm_network_security_group" "ledgerd" {
  name                = "${var.name_prefix}-ledgerd-nsg"
  location            = azurerm_resource_group.main.location
  resource_group_name = azurerm_resource_group.main.name

  security_rule {
    name                       = "AllowSSH"
    priority                   = 100
    direction                  = "Inbound"
    access                     = "Allow"
    protocol                   = "Tcp"
    source_port_range          = "*"
    destination_port_range     = "22"
    source_address_prefix      = var.allowed_cidr
    destination_address_prefix = "*"
  }

  security_rule {
    name                       = "AllowLedgerd"
    priority                   = 110
    direction                  = "Inbound"
    access                     = "Allow"
    protocol                   = "Tcp"
    source_port_range          = "*"
    destination_port_ranges    = ["7100", "7101"]
    source_address_prefix      = var.allowed_cidr
    destination_address_prefix = "*"
  }
}

resource "azurerm_public_ip" "ledgerd" {
  name                = "${var.name_prefix}-ledgerd-ip"
  location            = azurerm_resource_group.main.location
  resource_group_name = azurerm_resource_group.main.name
  allocation_method   = "Static"
  sku                 = "Standard"
}

resource "azurerm_network_interface" "ledgerd" {
  name                = "${var.name_prefix}-ledgerd-nic"
  location            = azurerm_resource_group.main.location
  resource_group_name = azurerm_resource_group.main.name

  ip_configuration {
    name                          = "internal"
    subnet_id                     = azurerm_subnet.main.id
    private_ip_address_allocation = "Dynamic"
    public_ip_address_id          = azurerm_public_ip.ledgerd.id
  }
}

resource "azurerm_network_interface_security_group_association" "ledgerd" {
  network_interface_id      = azurerm_network_interface.ledgerd.id
  network_security_group_id = azurerm_network_security_group.ledgerd.id
}

resource "azurerm_storage_account" "archive" {
  name                     = "axiomledger${random_string.suffix.result}"
  resource_group_name      = azurerm_resource_group.main.name
  location                 = azurerm_resource_group.main.location
  account_tier             = "Standard"
  account_replication_type = "LRS"
}

resource "azurerm_storage_container" "ledgers" {
  name                  = "ledgers"
  storage_account_name  = azurerm_storage_account.archive.name
  container_access_type = "private"
}

resource "azurerm_linux_virtual_machine" "ledgerd" {
  name                = "${var.name_prefix}-ledgerd"
  resource_group_name = azurerm_resource_group.main.name
  location            = azurerm_resource_group.main.location
  size                = "Standard_B1s"
  admin_username      = "axiom"
  network_interface_ids = [azurerm_network_interface.ledgerd.id]

  admin_ssh_key {
    username   = "axiom"
    public_key = var.admin_ssh_public_key
  }

  os_disk {
    caching              = "ReadWrite"
    storage_account_type = "Standard_LRS"
  }

  source_image_reference {
    publisher = "Canonical"
    offer     = "ubuntu-24_04-lts"
    sku       = "server"
    version   = "latest"
  }

  custom_data = base64encode(<<-EOT
    #!/bin/bash
    set -euo pipefail
    apt-get update && apt-get install -y curl ca-certificates
    curl -fsSL "${var.release_url}" | tar -xz -C /usr/local/bin axiomledger
    mkdir -p /var/lib/axiomledger/blobs
    cat <<'UNIT' > /etc/systemd/system/axiomledger-ledgerd.service
    [Unit]
    Description=AxiomLedger Single-Writer Sequencer
    After=network.target

    [Service]
    ExecStart=/usr/local/bin/axiomledger daemon ledgerd \
      --ledger /var/lib/axiomledger/active.ledger \
      --meta-ledger /var/lib/axiomledger/meta.ledger \
      --blobs-dir /var/lib/axiomledger/blobs \
      --human-root-pubkey ${var.human_root_pubkey} \
      --propose-addr tcp://0.0.0.0:7100 \
      --tip-addr tcp://0.0.0.0:7101
    Restart=always

    [Install]
    WantedBy=multi-user.target
    UNIT
    systemctl daemon-reload
    systemctl enable --now axiomledger-ledgerd
  EOT
  )
}

output "ledgerd_public_ip" {
  value = azurerm_public_ip.ledgerd.ip_address
}

output "ledgerd_private_ip" {
  value = azurerm_network_interface.ledgerd.private_ip_address
}

output "archive_storage_account" {
  value = azurerm_storage_account.archive.name
}
