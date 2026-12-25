terraform {
  required_version = ">= 1.6.0"
  required_providers {
    google = {
      source  = "hashicorp/google"
      version = "~> 5.0"
    }
  }
}

provider "google" {
  project = var.gcp_project
  region  = var.gcp_region
  zone    = var.gcp_zone
}

variable "gcp_project" {
  type = string
}

variable "gcp_region" {
  type    = string
  default = "us-central1"
}

variable "gcp_zone" {
  type    = string
  default = "us-central1-a"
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

variable "release_url" {
  type    = string
  default = "https://github.com/oakplume/axiumledger/releases/download/latest/axiomledger-linux-x86_64.tar.gz"
}

resource "google_compute_network" "main" {
  name                    = "${var.name_prefix}-vpc"
  auto_create_subnetworks = true
}

resource "google_compute_firewall" "allow_ledgerd" {
  name    = "${var.name_prefix}-allow-ledgerd"
  network = google_compute_network.main.name

  allow {
    protocol = "tcp"
    ports    = ["22", "7100", "7101"]
  }
  source_ranges = [var.allowed_cidr, "10.128.0.0/9"]
  target_tags   = ["axiomledger-ledgerd"]
}

resource "google_compute_firewall" "allow_oracle_ssh" {
  name    = "${var.name_prefix}-allow-oracle-ssh"
  network = google_compute_network.main.name

  allow {
    protocol = "tcp"
    ports    = ["22"]
  }
  source_ranges = [var.allowed_cidr]
  target_tags   = ["axiomledger-oracle"]
}

resource "google_storage_bucket" "ledger_archive" {
  name          = "${var.name_prefix}-${var.gcp_project}-archive"
  location      = var.gcp_region
  force_destroy = true
  versioning {
    enabled = true
  }
}

resource "google_compute_instance" "ledgerd" {
  name         = "${var.name_prefix}-ledgerd"
  machine_type = "e2-small"
  tags         = ["axiomledger-ledgerd"]

  boot_disk {
    initialize_params {
      image = "ubuntu-os-cloud/ubuntu-2404-lts-amd64"
    }
  }

  network_interface {
    network = google_compute_network.main.name
    access_config {}
  }

  metadata_startup_script = <<-EOT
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
}

resource "google_compute_instance" "oracle" {
  name         = "${var.name_prefix}-oracle"
  machine_type = "e2-medium"
  tags         = ["axiomledger-oracle"]

  boot_disk {
    initialize_params {
      image = "ubuntu-os-cloud/ubuntu-2404-lts-amd64"
    }
  }

  network_interface {
    network = google_compute_network.main.name
    access_config {}
  }

  metadata_startup_script = <<-EOT
    #!/bin/bash
    set -euo pipefail
    apt-get update && apt-get install -y curl ca-certificates git bubblewrap
    curl -fsSL "${var.release_url}" | tar -xz -C /usr/local/bin axiomledger
    mkdir -p /opt/axiomledger
    echo "LEDGERD_PROPOSE_ADDR=tcp://${google_compute_instance.ledgerd.network_interface[0].network_ip}:7100" > /opt/axiomledger/oracle.env
    echo "LEDGERD_TIP_ADDR=tcp://${google_compute_instance.ledgerd.network_interface[0].network_ip}:7101" >> /opt/axiomledger/oracle.env
  EOT
}

output "ledgerd_external_ip" {
  value = google_compute_instance.ledgerd.network_interface[0].access_config[0].nat_ip
}

output "ledgerd_internal_ip" {
  value = google_compute_instance.ledgerd.network_interface[0].network_ip
}

output "oracle_external_ip" {
  value = google_compute_instance.oracle.network_interface[0].access_config[0].nat_ip
}

output "archive_bucket" {
  value = google_storage_bucket.ledger_archive.name
}
