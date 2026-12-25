terraform {
  required_version = ">= 1.6.0"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
}

provider "aws" {
  region = var.aws_region
}

variable "aws_region" {
  type    = string
  default = "us-east-1"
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

variable "ssh_key_name" {
  type        = string
  description = "Existing EC2 key pair name for SSH access."
}

variable "release_url" {
  type    = string
  default = "https://github.com/oakplume/axiumledger/releases/download/latest/axiomledger-linux-x86_64.tar.gz"
}

data "aws_ami" "ubuntu" {
  most_recent = true
  owners      = ["099720109477"] # Canonical
  filter {
    name   = "name"
    values = ["ubuntu/images/hvm-ssd-gp3/ubuntu-noble-24.04-amd64-server-*"]
  }
}

resource "aws_vpc" "main" {
  cidr_block           = "10.42.0.0/16"
  enable_dns_hostnames = true
  tags                 = { Name = "${var.name_prefix}-vpc" }
}

resource "aws_internet_gateway" "gw" {
  vpc_id = aws_vpc.main.id
}

resource "aws_subnet" "public" {
  vpc_id                  = aws_vpc.main.id
  cidr_block              = "10.42.1.0/24"
  map_public_ip_on_launch = true
}

resource "aws_route_table" "public" {
  vpc_id = aws_vpc.main.id
  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.gw.id
  }
}

resource "aws_route_table_association" "public" {
  subnet_id      = aws_subnet.public.id
  route_table_id = aws_route_table.public.id
}

resource "aws_security_group" "ledgerd" {
  name   = "${var.name_prefix}-ledgerd-sg"
  vpc_id = aws_vpc.main.id

  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = [var.allowed_cidr]
  }
  ingress {
    from_port   = 7100
    to_port     = 7101
    protocol    = "tcp"
    cidr_blocks = ["10.42.0.0/16", var.allowed_cidr]
  }
  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_security_group" "oracle" {
  name   = "${var.name_prefix}-oracle-sg"
  vpc_id = aws_vpc.main.id

  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = [var.allowed_cidr]
  }
  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_s3_bucket" "ledger_archive" {
  bucket_prefix = "${var.name_prefix}-archive-"
  force_destroy = true
}

resource "aws_s3_bucket_versioning" "ledger_archive" {
  bucket = aws_s3_bucket.ledger_archive.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_instance" "ledgerd" {
  ami                    = data.aws_ami.ubuntu.id
  instance_type          = "t3.small"
  subnet_id              = aws_subnet.public.id
  vpc_security_group_ids = [aws_security_group.ledgerd.id]
  key_name               = var.ssh_key_name
  tags                   = { Name = "${var.name_prefix}-ledgerd" }

  user_data = <<-EOT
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

resource "aws_instance" "oracle" {
  ami                    = data.aws_ami.ubuntu.id
  instance_type          = "t3.medium"
  subnet_id              = aws_subnet.public.id
  vpc_security_group_ids = [aws_security_group.oracle.id]
  key_name               = var.ssh_key_name
  tags                   = { Name = "${var.name_prefix}-oracle" }

  user_data = <<-EOT
    #!/bin/bash
    set -euo pipefail
    apt-get update && apt-get install -y curl ca-certificates git bubblewrap
    curl -fsSL "${var.release_url}" | tar -xz -C /usr/local/bin axiomledger
    mkdir -p /opt/axiomledger
    echo "LEDGERD_PROPOSE_ADDR=tcp://${aws_instance.ledgerd.private_ip}:7100" > /opt/axiomledger/oracle.env
    echo "LEDGERD_TIP_ADDR=tcp://${aws_instance.ledgerd.private_ip}:7101" >> /opt/axiomledger/oracle.env
  EOT
}

output "ledgerd_public_ip" {
  value = aws_instance.ledgerd.public_ip
}

output "ledgerd_private_ip" {
  value = aws_instance.ledgerd.private_ip
}

output "oracle_public_ip" {
  value = aws_instance.oracle.public_ip
}

output "archive_bucket" {
  value = aws_s3_bucket.ledger_archive.bucket
}
