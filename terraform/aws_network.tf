################################################################################
# AWS Multi-Cloud Network Infrastructure
# Components: Transit Gateway, Direct Connect Gateway, Network Firewall, VPCs
# Purpose: Demonstrate enterprise-grade AWS networking for 9NEXUS role
################################################################################

terraform {
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
  required_version = ">= 1.5.0"
}

provider "aws" {
  region = var.aws_region
}

variable "aws_region" {
  description = "Primary AWS region"
  type        = string
  default     = "eu-west-2"
}

variable "environment" {
  description = "Deployment environment"
  type        = string
  default     = "production"
}

variable "vpc_cidr_hub" {
  description = "CIDR block for hub VPC"
  type        = string
  default     = "10.0.0.0/16"
}

variable "vpc_cidr_spoke_a" {
  description = "CIDR block for spoke A VPC (app workloads)"
  type        = string
  default     = "10.1.0.0/16"
}

variable "vpc_cidr_spoke_b" {
  description = "CIDR block for spoke B VPC (data workloads)"
  type        = string
  default     = "10.2.0.0/16"
}

variable "on_premises_cidr" {
  description = "On-premises network CIDR range"
  type        = string
  default     = "192.168.0.0/16"
}

variable "direct_connect_asn" {
  description = "BGP ASN for Direct Connect virtual gateway"
  type        = number
  default     = 64512
}

################################################################################
# VPCs
################################################################################

# Hub VPC — hosts Transit Gateway and Network Firewall
resource "aws_vpc" "hub" {
  cidr_block           = var.vpc_cidr_hub
  enable_dns_hostnames = true
  enable_dns_support   = true

  tags = {
    Name        = "hub-vpc"
    Environment = var.environment
    ManagedBy   = "terraform"
    Role        = "network-hub"
  }
}

# Spoke A VPC — application workloads
resource "aws_vpc" "spoke_a" {
  cidr_block           = var.vpc_cidr_spoke_a
  enable_dns_hostnames = true
  enable_dns_support   = true

  tags = {
    Name        = "spoke-a-vpc"
    Environment = var.environment
    ManagedBy   = "terraform"
    Role        = "app-workloads"
  }
}

# Spoke B VPC — data/analytics workloads
resource "aws_vpc" "spoke_b" {
  cidr_block           = var.vpc_cidr_spoke_b
  enable_dns_hostnames = true
  enable_dns_support   = true

  tags = {
    Name        = "spoke-b-vpc"
    Environment = var.environment
    ManagedBy   = "terraform"
    Role        = "data-workloads"
  }
}

################################################################################
# Subnets — Hub VPC
################################################################################

data "aws_availability_zones" "available" {
  state = "available"
}

resource "aws_subnet" "hub_tgw_az1" {
  vpc_id            = aws_vpc.hub.id
  cidr_block        = "10.0.0.0/28"
  availability_zone = data.aws_availability_zones.available.names[0]

  tags = {
    Name = "hub-tgw-subnet-az1"
    Role = "transit-gateway"
  }
}

resource "aws_subnet" "hub_tgw_az2" {
  vpc_id            = aws_vpc.hub.id
  cidr_block        = "10.0.0.16/28"
  availability_zone = data.aws_availability_zones.available.names[1]

  tags = {
    Name = "hub-tgw-subnet-az2"
    Role = "transit-gateway"
  }
}

resource "aws_subnet" "hub_firewall_az1" {
  vpc_id            = aws_vpc.hub.id
  cidr_block        = "10.0.1.0/28"
  availability_zone = data.aws_availability_zones.available.names[0]

  tags = {
    Name = "hub-firewall-subnet-az1"
    Role = "network-firewall"
  }
}

resource "aws_subnet" "hub_firewall_az2" {
  vpc_id            = aws_vpc.hub.id
  cidr_block        = "10.0.1.16/28"
  availability_zone = data.aws_availability_zones.available.names[1]

  tags = {
    Name = "hub-firewall-subnet-az2"
    Role = "network-firewall"
  }
}

################################################################################
# Transit Gateway
################################################################################

resource "aws_ec2_transit_gateway" "main" {
  description                     = "Main Transit Gateway — hub-spoke multi-VPC connectivity"
  amazon_side_asn                 = 64513
  auto_accept_shared_attachments  = "disable"
  default_route_table_association = "disable"
  default_route_table_propagation = "disable"
  dns_support                     = "enable"
  vpn_ecmp_support               = "enable"
  multicast_support               = "disable"

  tags = {
    Name        = "main-tgw"
    Environment = var.environment
    ManagedBy   = "terraform"
  }
}

# TGW route tables — separate tables for spoke isolation and on-premises routing
resource "aws_ec2_transit_gateway_route_table" "spoke" {
  transit_gateway_id = aws_ec2_transit_gateway.main.id

  tags = {
    Name = "tgw-spoke-rt"
    Role = "spoke-routing"
  }
}

resource "aws_ec2_transit_gateway_route_table" "on_premises" {
  transit_gateway_id = aws_ec2_transit_gateway.main.id

  tags = {
    Name = "tgw-on-premises-rt"
    Role = "on-premises-routing"
  }
}

# TGW attachments — Hub VPC
resource "aws_ec2_transit_gateway_vpc_attachment" "hub" {
  subnet_ids         = [aws_subnet.hub_tgw_az1.id, aws_subnet.hub_tgw_az2.id]
  transit_gateway_id = aws_ec2_transit_gateway.main.id
  vpc_id             = aws_vpc.hub.id

  transit_gateway_default_route_table_association = false
  transit_gateway_default_route_table_propagation = false

  tags = {
    Name = "tgw-attachment-hub"
  }
}

# TGW attachments — Spoke A VPC
resource "aws_ec2_transit_gateway_vpc_attachment" "spoke_a" {
  subnet_ids         = [aws_subnet.spoke_a_private.id]
  transit_gateway_id = aws_ec2_transit_gateway.main.id
  vpc_id             = aws_vpc.spoke_a.id

  transit_gateway_default_route_table_association = false
  transit_gateway_default_route_table_propagation = false

  tags = {
    Name = "tgw-attachment-spoke-a"
  }
}

resource "aws_subnet" "spoke_a_private" {
  vpc_id            = aws_vpc.spoke_a.id
  cidr_block        = "10.1.0.0/24"
  availability_zone = data.aws_availability_zones.available.names[0]

  tags = {
    Name = "spoke-a-private-subnet"
  }
}

resource "aws_subnet" "spoke_b_private" {
  vpc_id            = aws_vpc.spoke_b.id
  cidr_block        = "10.2.0.0/24"
  availability_zone = data.aws_availability_zones.available.names[0]

  tags = {
    Name = "spoke-b-private-subnet"
  }
}

# TGW attachments — Spoke B VPC
resource "aws_ec2_transit_gateway_vpc_attachment" "spoke_b" {
  subnet_ids         = [aws_subnet.spoke_b_private.id]
  transit_gateway_id = aws_ec2_transit_gateway.main.id
  vpc_id             = aws_vpc.spoke_b.id

  transit_gateway_default_route_table_association = false
  transit_gateway_default_route_table_propagation = false

  tags = {
    Name = "tgw-attachment-spoke-b"
  }
}

# Route table associations
resource "aws_ec2_transit_gateway_route_table_association" "spoke_a" {
  transit_gateway_attachment_id  = aws_ec2_transit_gateway_vpc_attachment.spoke_a.id
  transit_gateway_route_table_id = aws_ec2_transit_gateway_route_table.spoke.id
}

resource "aws_ec2_transit_gateway_route_table_association" "spoke_b" {
  transit_gateway_attachment_id  = aws_ec2_transit_gateway_vpc_attachment.spoke_b.id
  transit_gateway_route_table_id = aws_ec2_transit_gateway_route_table.spoke.id
}

# Static route: spoke VPCs default to hub (through Network Firewall)
resource "aws_ec2_transit_gateway_route" "spoke_default_to_hub" {
  destination_cidr_block         = "0.0.0.0/0"
  transit_gateway_attachment_id  = aws_ec2_transit_gateway_vpc_attachment.hub.id
  transit_gateway_route_table_id = aws_ec2_transit_gateway_route_table.spoke.id
}

################################################################################
# Direct Connect Gateway & Virtual Private Gateway
################################################################################

resource "aws_dx_gateway" "main" {
  name            = "main-dxgw"
  amazon_side_asn = var.direct_connect_asn
}

resource "aws_vpn_gateway" "main" {
  vpc_id          = aws_vpc.hub.id
  amazon_side_asn = var.direct_connect_asn

  tags = {
    Name        = "main-vgw"
    Environment = var.environment
  }
}

# Direct Connect Gateway association with Transit Gateway
resource "aws_dx_gateway_association" "tgw" {
  dx_gateway_id         = aws_dx_gateway.main.id
  associated_gateway_id = aws_ec2_transit_gateway.main.id

  allowed_prefixes = [
    var.vpc_cidr_hub,
    var.vpc_cidr_spoke_a,
    var.vpc_cidr_spoke_b,
  ]
}

################################################################################
# Site-to-Site VPN (BGP failover for Direct Connect)
################################################################################

resource "aws_customer_gateway" "on_premises_primary" {
  bgp_asn    = 65000
  ip_address = "203.0.113.1"  # Replace with actual on-premises public IP
  type       = "ipsec.1"

  tags = {
    Name = "on-premises-primary-cgw"
    Role = "vpn-failover"
  }
}

resource "aws_vpn_connection" "primary_failover" {
  vpn_gateway_id      = aws_vpn_gateway.main.id
  customer_gateway_id = aws_customer_gateway.on_premises_primary.id
  type                = "ipsec.1"
  static_routes_only  = false  # BGP routing

  tunnel1_inside_cidr   = "169.254.10.0/30"
  tunnel2_inside_cidr   = "169.254.10.4/30"

  tags = {
    Name = "primary-failover-vpn"
    Role = "direct-connect-failover"
  }
}

################################################################################
# AWS Network Firewall
################################################################################

# Stateful rule group — domain allow/blocklist
resource "aws_networkfirewall_rule_group" "domain_blocklist" {
  name     = "domain-blocklist"
  type     = "STATEFUL"
  capacity = 1000

  rule_group {
    rules_source {
      rules_source_list {
        generated_rules_type = "DENYLIST"
        target_types         = ["HTTP_HOST", "TLS_SNI"]
        targets = [
          ".malware-c2.example.com",
          ".phishing-domain.example.net",
          ".botnet-tracker.example.org",
        ]
      }
    }
  }

  tags = {
    Name        = "domain-blocklist"
    Environment = var.environment
  }
}

# Stateful rule group — Suricata IDS rules for threat detection
resource "aws_networkfirewall_rule_group" "suricata_ids" {
  name     = "suricata-ids-rules"
  type     = "STATEFUL"
  capacity = 5000

  rule_group {
    rules_source {
      rules_string = <<-EOT
        # Block known malicious IPs (Threat Intel feed simulation)
        drop ip [203.0.113.100,198.51.100.50] any -> $HOME_NET any (msg:"Threat Intel: Known malicious IP"; sid:1000001; rev:1;)
        # Detect lateral movement — SMB scanning
        alert tcp $HOME_NET any -> $HOME_NET 445 (msg:"Lateral Movement: SMB port scan detected"; threshold:type both,track by_src,count 10,seconds 60; sid:1000002; rev:1;)
        # Block SQL injection attempts
        alert http $EXTERNAL_NET any -> $HTTP_SERVERS $HTTP_PORTS (msg:"SQL Injection attempt detected"; content:"UNION SELECT"; nocase; http_uri; sid:1000003; rev:1;)
        # Detect C2 beacon traffic pattern
        alert http $HOME_NET any -> $EXTERNAL_NET $HTTP_PORTS (msg:"Possible C2 beacon — regular interval HTTP"; dsize:< 100; threshold:type both,track by_src,count 5,seconds 300; sid:1000004; rev:1;)
      EOT
    }

    stateful_rule_options {
      rule_order = "STRICT_ORDER"
    }
  }

  tags = {
    Name        = "suricata-ids-rules"
    Environment = var.environment
  }
}

# Network Firewall policy
resource "aws_networkfirewall_firewall_policy" "main" {
  name = "main-firewall-policy"

  firewall_policy {
    stateless_default_actions          = ["aws:forward_to_sfe"]
    stateless_fragment_default_actions = ["aws:forward_to_sfe"]

    stateful_rule_group_reference {
      resource_arn = aws_networkfirewall_rule_group.domain_blocklist.arn
      priority     = 100
    }

    stateful_rule_group_reference {
      resource_arn = aws_networkfirewall_rule_group.suricata_ids.arn
      priority     = 200
    }

    stateful_default_actions = ["aws:drop_established", "aws:alert_established"]

    stateful_engine_options {
      rule_order = "STRICT_ORDER"
    }
  }

  tags = {
    Name        = "main-firewall-policy"
    Environment = var.environment
  }
}

# Network Firewall — deployed in hub VPC
resource "aws_networkfirewall_firewall" "main" {
  name                = "main-network-firewall"
  firewall_policy_arn = aws_networkfirewall_firewall_policy.main.arn
  vpc_id              = aws_vpc.hub.id

  subnet_mapping {
    subnet_id = aws_subnet.hub_firewall_az1.id
  }

  subnet_mapping {
    subnet_id = aws_subnet.hub_firewall_az2.id
  }

  firewall_policy_change_protection = false
  subnet_change_protection          = false

  tags = {
    Name        = "main-network-firewall"
    Environment = var.environment
  }
}

# CloudWatch log group for Network Firewall alerts
resource "aws_cloudwatch_log_group" "firewall_alerts" {
  name              = "/aws/network-firewall/alerts"
  retention_in_days = 30

  tags = {
    Name = "network-firewall-alerts"
  }
}

resource "aws_networkfirewall_logging_configuration" "main" {
  firewall_arn = aws_networkfirewall_firewall.main.arn

  logging_configuration {
    log_destination_config {
      log_destination = {
        logGroup = aws_cloudwatch_log_group.firewall_alerts.name
      }
      log_destination_type = "CloudWatchLogs"
      log_type             = "ALERT"
    }

    log_destination_config {
      log_destination = {
        logGroup = "/aws/network-firewall/flow"
      }
      log_destination_type = "CloudWatchLogs"
      log_type             = "FLOW"
    }
  }
}

################################################################################
# Route 53 Private Hosted Zones
################################################################################

resource "aws_route53_zone" "internal" {
  name    = "internal.company.local"
  comment = "Internal DNS resolution for multi-cloud services"

  vpc {
    vpc_id = aws_vpc.hub.id
  }

  vpc {
    vpc_id = aws_vpc.spoke_a.id
  }

  vpc {
    vpc_id = aws_vpc.spoke_b.id
  }

  tags = {
    Name        = "internal-dns-zone"
    Environment = var.environment
  }
}

################################################################################
# Outputs
################################################################################

output "transit_gateway_id" {
  description = "Transit Gateway ID"
  value       = aws_ec2_transit_gateway.main.id
}

output "network_firewall_arn" {
  description = "Network Firewall ARN"
  value       = aws_networkfirewall_firewall.main.arn
}

output "dx_gateway_id" {
  description = "Direct Connect Gateway ID"
  value       = aws_dx_gateway.main.id
}

output "hub_vpc_id" {
  description = "Hub VPC ID"
  value       = aws_vpc.hub.id
}

output "spoke_a_vpc_id" {
  description = "Spoke A VPC ID"
  value       = aws_vpc.spoke_a.id
}

output "spoke_b_vpc_id" {
  description = "Spoke B VPC ID"
  value       = aws_vpc.spoke_b.id
}

output "vpn_connection_id" {
  description = "Primary VPN connection ID (Direct Connect failover)"
  value       = aws_vpn_connection.primary_failover.id
}

output "internal_dns_zone_id" {
  description = "Route 53 internal hosted zone ID"
  value       = aws_route53_zone.internal.zone_id
}
