# Multi-Cloud Network Engineering POC

A production-grade demonstration of multi-cloud network engineering across AWS, Azure, and GCP — featuring AWS Transit Gateway, Direct Connect, Network Firewall, GCP VPC with Cloud Interconnect, Zscaler ZIA/ZPA simulation, zero-trust policy automation, and network drift detection.

Built to demonstrate capability for the 9NEXUS Cloud Network Engineer role.

---

## Architecture Overview

```
                    ┌─────────────────────────────────────┐
                    │          AWS Cloud                   │
                    │  ┌──────────────┐  ┌─────────────┐  │
                    │  │Transit Gateway│  │Network FW   │  │
                    │  │(Hub-spoke)   │  │(Stateful IDS│  │
                    │  └──────┬───────┘  └─────────────┘  │
                    │         │ Direct Connect / VPN       │
                    └─────────┼───────────────────────────┘
                              │ BGP
          On-Premises ────────┤
                              │
                    ┌─────────┼───────────────────────────┐
                    │         │  GCP Cloud                 │
                    │  ┌──────┴───────┐  ┌─────────────┐  │
                    │  │Cloud         │  │Cloud Armor  │  │
                    │  │Interconnect  │  │(WAF/DDoS)   │  │
                    │  └──────────────┘  └─────────────┘  │
                    └─────────────────────────────────────┘
                              │
                    ┌─────────┴───────────────────────────┐
                    │  Zero Trust (Zscaler Simulation)     │
                    │  ZPA App Connectors  ZIA Internet    │
                    └─────────────────────────────────────┘
```

## Components

| Component | Technology | Description |
|-----------|------------|-------------|
| `terraform/aws_network.tf` | Terraform + AWS | Transit Gateway, Direct Connect GW, Network Firewall, VPCs |
| `terraform/gcp_network.tf` | Terraform + GCP | VPC, Cloud Interconnect, Cloud Armor, firewall rules |
| `src/zscaler_policy_manager.py` | Python | ZPA/ZIA policy simulation, audit, and enforcement |
| `src/network_drift_detector.py` | Python | Compares current vs expected network config, raises alerts |
| `tests/test_zscaler_policy_manager.py` | pytest | 15+ tests for ZPA/ZIA policy management |
| `tests/test_network_drift_detector.py` | pytest | 15+ tests for drift detection logic |

## Key Features

- **AWS Direct Connect** with BGP active/passive failover to Site-to-Site VPN
- **AWS Transit Gateway** hub-spoke architecture with route table segregation
- **AWS Network Firewall** with stateful domain/IP blocklists and Suricata IDS rules
- **GCP VPC** with Cloud Interconnect dedicated connectivity and Cloud Armor WAF
- **Zscaler ZPA simulation** — app connector health checks, policy enforcement, user access audit
- **Zscaler ZIA simulation** — internet traffic policy management, category blocking, threat intel feeds
- **Network drift detection** — compares Terraform state expected config against live cloud state
- **GitHub Actions CI/CD** — Terraform plan/apply pipeline with drift detection gate

## Running Tests

```bash
pip install -r requirements.txt
pytest tests/ -v --tb=short
```

Expected: 30+ tests, all passing.

## Terraform Usage

```bash
cd terraform/
terraform init
terraform plan -var-file="terraform.tfvars"
# terraform apply  # requires valid AWS/GCP credentials
```

## GitHub Actions

The `.github/workflows/network-ci.yml` pipeline runs on every PR:
1. `terraform fmt` check
2. `terraform validate`
3. `terraform plan` (dry run)
4. Drift detection check
5. pytest test suite

## Requirements

See `requirements.txt` for full dependency list. Key dependencies:
- `boto3` — AWS SDK
- `google-cloud-compute` — GCP Compute API
- `pytest` — test runner
- `pyyaml` — config parsing
- `requests` — HTTP client for Zscaler API simulation

---

*POC for Mourya Padmanabhuni — Cloud Network Engineer application at 9NEXUS*
*GitHub: https://github.com/mouryapt*
