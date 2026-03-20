################################################################################
# GCP Multi-Cloud Network Infrastructure
# Components: VPC, Cloud Interconnect, Cloud Armor, Shared VPC, Firewall Rules
# Purpose: Demonstrate GCP enterprise networking for 9NEXUS role
################################################################################

terraform {
  required_providers {
    google = {
      source  = "hashicorp/google"
      version = "~> 5.0"
    }
  }
}

provider "google" {
  project = var.gcp_project_id
  region  = var.gcp_region
}

variable "gcp_project_id" {
  description = "GCP project ID"
  type        = string
  default     = "my-network-project"
}

variable "gcp_region" {
  description = "GCP region for network resources"
  type        = string
  default     = "europe-west2"
}

variable "gcp_zone" {
  description = "GCP zone for zonal resources"
  type        = string
  default     = "europe-west2-a"
}

variable "on_premises_bgp_asn" {
  description = "BGP ASN for on-premises router"
  type        = number
  default     = 65000
}

variable "interconnect_bandwidth" {
  description = "Cloud Interconnect bandwidth allocation"
  type        = string
  default     = "BPS_10G"
}

################################################################################
# VPC Network
################################################################################

resource "google_compute_network" "main" {
  name                            = "main-vpc"
  auto_create_subnetworks         = false
  routing_mode                    = "GLOBAL"
  delete_default_routes_on_create = true
  description                     = "Main VPC for multi-cloud network engineering POC"
}

# Shared VPC host project enablement
resource "google_compute_shared_vpc_host_project" "host" {
  project = var.gcp_project_id
}

################################################################################
# Subnets
################################################################################

resource "google_compute_subnetwork" "app_tier" {
  name          = "app-tier-subnet"
  ip_cidr_range = "10.10.0.0/24"
  region        = var.gcp_region
  network       = google_compute_network.main.id

  private_ip_google_access = true
  log_config {
    aggregation_interval = "INTERVAL_5_SEC"
    flow_sampling        = 0.5
    metadata             = "INCLUDE_ALL_METADATA"
  }

  secondary_ip_range {
    range_name    = "pods"
    ip_cidr_range = "10.20.0.0/16"
  }

  secondary_ip_range {
    range_name    = "services"
    ip_cidr_range = "10.30.0.0/20"
  }
}

resource "google_compute_subnetwork" "data_tier" {
  name          = "data-tier-subnet"
  ip_cidr_range = "10.11.0.0/24"
  region        = var.gcp_region
  network       = google_compute_network.main.id

  private_ip_google_access = true
  log_config {
    aggregation_interval = "INTERVAL_5_SEC"
    flow_sampling        = 0.5
    metadata             = "INCLUDE_ALL_METADATA"
  }
}

resource "google_compute_subnetwork" "interconnect_subnet" {
  name          = "interconnect-subnet"
  ip_cidr_range = "10.12.0.0/29"
  region        = var.gcp_region
  network       = google_compute_network.main.id
  description   = "Subnet for Cloud Interconnect VLAN attachments"
}

################################################################################
# Cloud Router (for BGP with Cloud Interconnect)
################################################################################

resource "google_compute_router" "main" {
  name    = "main-cloud-router"
  network = google_compute_network.main.id
  region  = var.gcp_region

  bgp {
    asn               = 16550  # Google's Cloud Router ASN for Interconnect
    advertise_mode    = "CUSTOM"
    advertised_groups = ["ALL_SUBNETS"]

    advertised_ip_ranges {
      range       = "10.10.0.0/24"
      description = "App tier subnet"
    }

    advertised_ip_ranges {
      range       = "10.11.0.0/24"
      description = "Data tier subnet"
    }
  }
}

################################################################################
# Cloud Interconnect — Dedicated Interconnect
################################################################################

resource "google_compute_interconnect_attachment" "primary" {
  name         = "primary-interconnect-attachment"
  description  = "Primary Cloud Interconnect VLAN attachment — 10Gbps dedicated"
  interconnect = "https://www.googleapis.com/compute/v1/projects/${var.gcp_project_id}/global/interconnects/primary-interconnect"
  router       = google_compute_router.main.id
  region       = var.gcp_region
  type         = "DEDICATED"
  vlan_tag8021q = 100
  bandwidth    = var.interconnect_bandwidth
  admin_enabled = true

  timeouts {
    create = "30m"
    update = "30m"
    delete = "30m"
  }
}

resource "google_compute_interconnect_attachment" "secondary" {
  name         = "secondary-interconnect-attachment"
  description  = "Secondary Cloud Interconnect VLAN attachment — redundant path"
  interconnect = "https://www.googleapis.com/compute/v1/projects/${var.gcp_project_id}/global/interconnects/secondary-interconnect"
  router       = google_compute_router.main.id
  region       = var.gcp_region
  type         = "DEDICATED"
  vlan_tag8021q = 101
  bandwidth    = var.interconnect_bandwidth
  admin_enabled = true

  timeouts {
    create = "30m"
    update = "30m"
    delete = "30m"
  }
}

# BGP peer for primary interconnect
resource "google_compute_router_peer" "primary_bgp" {
  name            = "primary-bgp-peer"
  router          = google_compute_router.main.name
  region          = var.gcp_region
  interface       = google_compute_router_interface.primary.name
  peer_ip_address = "169.254.20.1"
  peer_asn        = var.on_premises_bgp_asn
  advertised_route_priority = 100
}

resource "google_compute_router_interface" "primary" {
  name       = "primary-router-interface"
  router     = google_compute_router.main.name
  region     = var.gcp_region
  ip_range   = "169.254.20.2/29"
  interconnect_attachment = google_compute_interconnect_attachment.primary.self_link
}

resource "google_compute_router_peer" "secondary_bgp" {
  name            = "secondary-bgp-peer"
  router          = google_compute_router.main.name
  region          = var.gcp_region
  interface       = google_compute_router_interface.secondary.name
  peer_ip_address = "169.254.21.1"
  peer_asn        = var.on_premises_bgp_asn
  advertised_route_priority = 200  # Lower priority = failover path
}

resource "google_compute_router_interface" "secondary" {
  name       = "secondary-router-interface"
  router     = google_compute_router.main.name
  region     = var.gcp_region
  ip_range   = "169.254.21.2/29"
  interconnect_attachment = google_compute_interconnect_attachment.secondary.self_link
}

################################################################################
# Firewall Rules
################################################################################

# Allow internal traffic within VPC
resource "google_compute_firewall" "allow_internal" {
  name    = "allow-internal-traffic"
  network = google_compute_network.main.id

  allow {
    protocol = "tcp"
  }
  allow {
    protocol = "udp"
  }
  allow {
    protocol = "icmp"
  }

  source_ranges = [
    "10.10.0.0/24",
    "10.11.0.0/24",
    "10.12.0.0/29",
  ]

  priority    = 1000
  description = "Allow all internal traffic within VPC subnets"
}

# Allow on-premises traffic via Cloud Interconnect
resource "google_compute_firewall" "allow_on_premises" {
  name    = "allow-on-premises-traffic"
  network = google_compute_network.main.id

  allow {
    protocol = "tcp"
    ports    = ["22", "443", "8443", "8080"]
  }
  allow {
    protocol = "icmp"
  }

  source_ranges = ["192.168.0.0/16"]
  target_tags   = ["on-premises-accessible"]
  priority      = 1000
  description   = "Allow specific traffic from on-premises network via Cloud Interconnect"
}

# Deny all external traffic by default (egress)
resource "google_compute_firewall" "deny_all_egress" {
  name      = "deny-all-egress"
  network   = google_compute_network.main.id
  direction = "EGRESS"

  deny {
    protocol = "all"
  }

  destination_ranges = ["0.0.0.0/0"]
  priority           = 65534
  description        = "Default deny all egress — allow rules take precedence"
}

# Allow egress to Google APIs via Private Google Access
resource "google_compute_firewall" "allow_google_apis_egress" {
  name      = "allow-google-apis-egress"
  network   = google_compute_network.main.id
  direction = "EGRESS"

  allow {
    protocol = "tcp"
    ports    = ["443"]
  }

  destination_ranges = ["199.36.153.4/30", "199.36.153.8/30"]
  priority           = 1000
  description        = "Allow egress to Google APIs via restricted/private ranges"
}

# Log all denied traffic
resource "google_compute_firewall" "log_denied_traffic" {
  name    = "log-denied-traffic"
  network = google_compute_network.main.id

  deny {
    protocol = "all"
  }

  source_ranges = ["0.0.0.0/0"]
  priority      = 65535
  description   = "Catch-all deny with logging enabled"

  log_config {
    metadata = "INCLUDE_ALL_METADATA"
  }
}

################################################################################
# Cloud Armor Security Policy (WAF)
################################################################################

resource "google_compute_security_policy" "main_waf" {
  name        = "main-waf-policy"
  description = "Cloud Armor WAF policy — DDoS protection and threat blocking"

  # OWASP Top 10 protection
  rule {
    action   = "deny(403)"
    priority = 1000
    match {
      expr {
        expression = "evaluatePreconfiguredExpr('sqli-v33-stable')"
      }
    }
    description = "Block SQL injection attacks"
  }

  rule {
    action   = "deny(403)"
    priority = 1001
    match {
      expr {
        expression = "evaluatePreconfiguredExpr('xss-v33-stable')"
      }
    }
    description = "Block XSS attacks"
  }

  rule {
    action   = "deny(403)"
    priority = 1002
    match {
      expr {
        expression = "evaluatePreconfiguredExpr('lfi-v33-stable')"
      }
    }
    description = "Block Local File Inclusion attacks"
  }

  # Rate limiting — DDoS mitigation
  rule {
    action   = "throttle"
    priority = 2000
    match {
      versioned_expr = "SRC_IPS_V1"
      config {
        src_ip_ranges = ["*"]
      }
    }
    description = "Rate limit all sources — DDoS mitigation"
    rate_limit_options {
      conform_action = "allow"
      exceed_action  = "deny(429)"
      rate_limit_threshold {
        count        = 1000
        interval_sec = 60
      }
    }
  }

  # Block known threat intelligence IP ranges
  rule {
    action   = "deny(403)"
    priority = 500
    match {
      versioned_expr = "SRC_IPS_V1"
      config {
        src_ip_ranges = ["203.0.113.0/24", "198.51.100.0/24"]
      }
    }
    description = "Block known threat intelligence IP ranges"
  }

  # Default allow
  rule {
    action   = "allow"
    priority = 2147483647
    match {
      versioned_expr = "SRC_IPS_V1"
      config {
        src_ip_ranges = ["*"]
      }
    }
    description = "Default allow rule"
  }

  adaptive_protection_config {
    layer_7_ddos_defense_config {
      enable          = true
      rule_visibility = "STANDARD"
    }
  }
}

################################################################################
# DNS — Cloud DNS
################################################################################

resource "google_dns_managed_zone" "internal" {
  name        = "internal-zone"
  dns_name    = "gcp.internal.company.local."
  description = "Internal DNS zone for GCP workloads"
  visibility  = "private"

  private_visibility_config {
    networks {
      network_url = google_compute_network.main.id
    }
  }
}

################################################################################
# Outputs
################################################################################

output "vpc_network_id" {
  description = "GCP VPC Network ID"
  value       = google_compute_network.main.id
}

output "app_tier_subnet_id" {
  description = "App tier subnet ID"
  value       = google_compute_subnetwork.app_tier.id
}

output "cloud_router_id" {
  description = "Cloud Router ID"
  value       = google_compute_router.main.id
}

output "primary_interconnect_attachment_id" {
  description = "Primary Cloud Interconnect attachment ID"
  value       = google_compute_interconnect_attachment.primary.id
}

output "cloud_armor_policy_id" {
  description = "Cloud Armor WAF policy ID"
  value       = google_compute_security_policy.main_waf.id
}

output "internal_dns_zone_name" {
  description = "Internal Cloud DNS zone name"
  value       = google_dns_managed_zone.internal.name
}
