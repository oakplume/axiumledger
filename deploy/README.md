# AxiomLedger Distributed Deployment Templates

Reference Terraform and Kubernetes manifests for testing distributed AxiomLedger
topologies across **AWS**, **GCP**, **Azure**, and **Kubernetes**.

> **Security Note (`v0.1.0`):** `nng` `tcp://` sockets (`7100` / `7101`) are
> plaintext. Always restrict ingress to private VPCs/VPNs or tunnel via
> **SSH port-forwarding, WireGuard, Tailscale, or PrivateLink** — never expose
> `7100`/`7101` to `0.0.0.0/0`.

---

## 1. Hybrid Split-Plane (Ledger in Kubernetes + Local Clients + Oracle on EC2)

1. Deploy `ledgerd` as a single-writer `StatefulSet` (`replicas: 1`) with persistent storage:
   ```bash
   kubectl create namespace axiomledger
   kubectl -n axiomledger create secret generic axiomledger-config \
     --from-literal=human_root_pubkey=<HUMAN_PUBKEY_HEX>
   kubectl apply -f deploy/k8s/ledgerd-statefulset.yaml
   ```
2. Connect local clients (developer laptops, IAO, Claude, Codex) via port-forward or internal LoadBalancer:
   ```bash
   kubectl -n axiomledger port-forward svc/axiomledger-ledgerd 7100:7100 7101:7101
   axiomledger swarm-board --propose-addr tcp://127.0.0.1:7100 --tip-addr tcp://127.0.0.1:7101
   ```
3. Run `axiomledger daemon oracle` on an isolated EC2 / VM inside the same VPC pointing at `ledgerd`'s internal endpoint:
   ```bash
   axiomledger daemon oracle \
     --repo /path/to/repo \
     --key /secure/oracle.key \
     --propose-addr tcp://<LEDGERD_INTERNAL_IP>:7100 \
     --tip-addr tcp://<LEDGERD_INTERNAL_IP>:7101 \
     --verify-cmd cargo --verify-arg test
   ```

---

## 2. Cloud Test Stacks (Terraform)

### AWS (`deploy/terraform/aws`)
Provisions a VPC, `ledgerd` EC2 instance, isolated `oracle` EC2 instance, and versioned S3 archive bucket:
```bash
cd deploy/terraform/aws
terraform init
terraform apply \
  -var="allowed_cidr=<YOUR_IP>/32" \
  -var="human_root_pubkey=<HUMAN_PUBKEY_HEX>" \
  -var="ssh_key_name=<YOUR_EC2_KEYPAIR>"
```

### GCP (`deploy/terraform/gcp`)
Provisions a VPC, `ledgerd` GCE VM, isolated `oracle` GCE VM, and versioned GCS archive bucket:
```bash
cd deploy/terraform/gcp
terraform init
terraform apply \
  -var="gcp_project=<YOUR_PROJECT_ID>" \
  -var="allowed_cidr=<YOUR_IP>/32" \
  -var="human_root_pubkey=<HUMAN_PUBKEY_HEX>"
```

### Azure (`deploy/terraform/azure`)
Provisions a Resource Group, VNet + NSG, `ledgerd` Linux VM, and private Azure Storage archive container:
```bash
cd deploy/terraform/azure
terraform init
terraform apply \
  -var="allowed_cidr=<YOUR_IP>/32" \
  -var="human_root_pubkey=<HUMAN_PUBKEY_HEX>" \
  -var="admin_ssh_public_key=$(cat ~/.ssh/id_ed25519.pub)"
```

### Connecting Your Local CLI Safely Over SSH Tunnel
```bash
ssh -N -L 7100:127.0.0.1:7100 -L 7101:127.0.0.1:7101 ubuntu@<LEDGERD_PUBLIC_IP>
# In another terminal:
axiomledger swarm-board --propose-addr tcp://127.0.0.1:7100 --tip-addr tcp://127.0.0.1:7101
```
