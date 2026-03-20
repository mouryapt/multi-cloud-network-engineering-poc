#!/usr/bin/env python3
"""
Network Drift Detector — Multi-Cloud Network Configuration Drift Detection
Compares expected (Terraform state / config) vs actual (live cloud API) network config.
Raises alerts on drift and generates remediation recommendations.

Supports: AWS VPC/Security Groups/NACLs/Route Tables, GCP Firewall Rules, Generic config diff
"""

import json
import logging
import hashlib
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from typing import Any, Optional
from enum import Enum
import yaml

logging.basicConfig(level=logging.INFO, format="%(asctime)s  %(levelname)s  %(message)s")
logger = logging.getLogger(__name__)


# ── Enums ─────────────────────────────────────────────────────────────────────

class DriftSeverity(str, Enum):
    INFO = "INFO"
    WARNING = "WARNING"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class DriftType(str, Enum):
    MISSING_RESOURCE = "MISSING_RESOURCE"
    EXTRA_RESOURCE = "EXTRA_RESOURCE"
    CONFIG_MISMATCH = "CONFIG_MISMATCH"
    SECURITY_VIOLATION = "SECURITY_VIOLATION"
    ROUTE_DRIFT = "ROUTE_DRIFT"
    FIREWALL_RULE_DRIFT = "FIREWALL_RULE_DRIFT"


class CloudProvider(str, Enum):
    AWS = "AWS"
    GCP = "GCP"
    AZURE = "AZURE"


# ── Data Classes ──────────────────────────────────────────────────────────────

@dataclass
class NetworkResource:
    """Represents a network resource (VPC, subnet, firewall rule, route, etc.)."""
    resource_id: str
    resource_type: str
    cloud_provider: CloudProvider
    region: str
    config: dict[str, Any]
    tags: dict[str, str] = field(default_factory=dict)
    managed_by_terraform: bool = True
    last_modified: Optional[str] = None

    def config_hash(self) -> str:
        """Generate a hash of the resource config for drift detection."""
        config_str = json.dumps(self.config, sort_keys=True)
        return hashlib.sha256(config_str.encode()).hexdigest()[:16]

    def to_dict(self) -> dict:
        return {**asdict(self), "config_hash": self.config_hash()}


@dataclass
class DriftFinding:
    """Represents a single drift finding between expected and actual state."""
    finding_id: str
    drift_type: DriftType
    severity: DriftSeverity
    resource_id: str
    resource_type: str
    cloud_provider: CloudProvider
    region: str
    description: str
    expected_value: Any = None
    actual_value: Any = None
    field_path: str = ""
    remediation: str = ""
    auto_remediable: bool = False
    detected_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class DriftReport:
    """Complete drift detection report."""
    report_id: str
    scan_timestamp: str
    cloud_providers: list[CloudProvider]
    total_resources_scanned: int
    drift_free_resources: int
    findings: list[DriftFinding]
    scan_duration_seconds: float = 0.0

    @property
    def has_critical_drift(self) -> bool:
        return any(f.severity == DriftSeverity.CRITICAL for f in self.findings)

    @property
    def has_security_violations(self) -> bool:
        return any(f.drift_type == DriftType.SECURITY_VIOLATION for f in self.findings)

    @property
    def summary(self) -> dict:
        severity_counts = {}
        for finding in self.findings:
            severity_counts[finding.severity.value] = severity_counts.get(finding.severity.value, 0) + 1
        return {
            "report_id": self.report_id,
            "scan_timestamp": self.scan_timestamp,
            "total_resources_scanned": self.total_resources_scanned,
            "drift_free_resources": self.drift_free_resources,
            "total_findings": len(self.findings),
            "severity_breakdown": severity_counts,
            "has_critical_drift": self.has_critical_drift,
            "has_security_violations": self.has_security_violations,
        }


# ── Expected State Store ──────────────────────────────────────────────────────

class ExpectedStateStore:
    """
    Stores the expected (desired) state of network resources.
    In production, this would be populated from Terraform state files or a CMDB.
    """

    def __init__(self):
        self._state: dict[str, NetworkResource] = {}

    def load_from_dict(self, resources: list[dict]) -> int:
        """Load expected state from a list of resource dicts."""
        loaded = 0
        for r in resources:
            resource = NetworkResource(
                resource_id=r["resource_id"],
                resource_type=r["resource_type"],
                cloud_provider=CloudProvider(r["cloud_provider"]),
                region=r["region"],
                config=r["config"],
                tags=r.get("tags", {}),
                managed_by_terraform=r.get("managed_by_terraform", True),
            )
            self._state[resource.resource_id] = resource
            loaded += 1
        logger.info(f"Loaded {loaded} resources into expected state store")
        return loaded

    def load_from_yaml(self, yaml_content: str) -> int:
        """Load expected state from YAML content."""
        data = yaml.safe_load(yaml_content)
        return self.load_from_dict(data.get("resources", []))

    def get(self, resource_id: str) -> Optional[NetworkResource]:
        return self._state.get(resource_id)

    def all_resources(self) -> list[NetworkResource]:
        return list(self._state.values())

    def resource_ids(self) -> set[str]:
        return set(self._state.keys())


# ── Actual State Provider ─────────────────────────────────────────────────────

class ActualStateProvider:
    """
    Provides actual (live) state of network resources from cloud APIs.
    In production, uses boto3 (AWS), google-cloud-compute (GCP), azure-mgmt (Azure).
    This implementation provides simulation for testing and demonstration.
    """

    def __init__(self):
        self._simulated_state: dict[str, NetworkResource] = {}
        self._simulate_drift_for: set[str] = set()
        self._simulate_missing: set[str] = set()
        self._simulate_extra: list[NetworkResource] = []

    def add_simulated_resource(self, resource: NetworkResource) -> None:
        """Add a resource to the simulated live state."""
        self._simulated_state[resource.resource_id] = resource

    def simulate_drift(self, resource_id: str) -> None:
        """Mark a resource as having drift (config differs from expected)."""
        self._simulate_drift_for.add(resource_id)

    def simulate_missing(self, resource_id: str) -> None:
        """Mark a resource as missing from live state."""
        self._simulate_missing.add(resource_id)

    def simulate_extra_resource(self, resource: NetworkResource) -> None:
        """Add a resource that exists in live state but not in expected state."""
        self._simulate_extra.append(resource)

    def get_resource(self, resource_id: str) -> Optional[NetworkResource]:
        """Fetch a resource from live cloud state."""
        if resource_id in self._simulate_missing:
            return None

        resource = self._simulated_state.get(resource_id)
        if resource and resource_id in self._simulate_drift_for:
            # Simulate config drift by modifying a field
            drifted_config = dict(resource.config)
            drifted_config["_drift_injected"] = True
            if "ingress_rules" in drifted_config:
                drifted_config["ingress_rules"] = drifted_config["ingress_rules"] + [
                    {"protocol": "tcp", "port": 22, "source": "0.0.0.0/0", "description": "UNAUTHORIZED SSH access"}
                ]
            return NetworkResource(
                resource_id=resource.resource_id,
                resource_type=resource.resource_type,
                cloud_provider=resource.cloud_provider,
                region=resource.region,
                config=drifted_config,
                tags=resource.tags,
                managed_by_terraform=resource.managed_by_terraform,
            )
        return resource

    def list_all_resources(self, cloud_provider: CloudProvider) -> list[NetworkResource]:
        """List all resources in live state for a given cloud provider."""
        resources = [
            r for r in self._simulated_state.values()
            if r.cloud_provider == cloud_provider and r.resource_id not in self._simulate_missing
        ]
        return resources + [r for r in self._simulate_extra if r.cloud_provider == cloud_provider]


# ── Drift Detector ────────────────────────────────────────────────────────────

class NetworkDriftDetector:
    """
    Main drift detection engine.
    Compares expected state (Terraform/CMDB) against actual live cloud state.
    """

    # Security-sensitive fields that trigger CRITICAL severity on drift
    SECURITY_SENSITIVE_FIELDS = {
        "ingress_rules", "egress_rules", "firewall_rules", "nacl_rules",
        "security_group_rules", "allowed_ranges", "denied_ranges",
    }

    def __init__(self, expected_store: ExpectedStateStore, actual_provider: ActualStateProvider):
        self.expected = expected_store
        self.actual = actual_provider
        self._finding_counter = 0

    def _next_finding_id(self) -> str:
        self._finding_counter += 1
        return f"DRIFT-{self._finding_counter:04d}"

    def detect_drift(self, cloud_providers: Optional[list[CloudProvider]] = None) -> DriftReport:
        """
        Run a full drift detection scan across all (or specified) cloud providers.
        Returns a DriftReport with all findings.
        """
        import time
        start_time = time.time()

        scan_timestamp = datetime.now(timezone.utc).isoformat()
        report_id = f"DR-{hashlib.sha256(scan_timestamp.encode()).hexdigest()[:8].upper()}"

        if cloud_providers is None:
            cloud_providers = list(CloudProvider)

        all_findings: list[DriftFinding] = []
        total_scanned = 0
        drift_free = 0

        expected_resources = self.expected.all_resources()
        expected_ids = self.expected.resource_ids()

        # 1. Check all expected resources against actual state
        for expected_resource in expected_resources:
            if cloud_providers and expected_resource.cloud_provider not in cloud_providers:
                continue

            total_scanned += 1
            findings = self._compare_resource(expected_resource)

            if findings:
                all_findings.extend(findings)
            else:
                drift_free += 1

        # 2. Check for extra resources in actual state (not in expected)
        for provider in cloud_providers:
            actual_resources = self.actual.list_all_resources(provider)
            for actual_resource in actual_resources:
                if actual_resource.resource_id not in expected_ids:
                    finding = DriftFinding(
                        finding_id=self._next_finding_id(),
                        drift_type=DriftType.EXTRA_RESOURCE,
                        severity=DriftSeverity.WARNING,
                        resource_id=actual_resource.resource_id,
                        resource_type=actual_resource.resource_type,
                        cloud_provider=actual_resource.cloud_provider,
                        region=actual_resource.region,
                        description=f"Resource exists in live cloud but not in Terraform state — possible unmanaged resource",
                        actual_value=actual_resource.to_dict(),
                        remediation=f"Import resource into Terraform state: `terraform import {actual_resource.resource_type}.{actual_resource.resource_id} {actual_resource.resource_id}`",
                        auto_remediable=False,
                    )
                    all_findings.append(finding)

        duration = time.time() - start_time

        return DriftReport(
            report_id=report_id,
            scan_timestamp=scan_timestamp,
            cloud_providers=cloud_providers,
            total_resources_scanned=total_scanned,
            drift_free_resources=drift_free,
            findings=all_findings,
            scan_duration_seconds=round(duration, 3),
        )

    def _compare_resource(self, expected: NetworkResource) -> list[DriftFinding]:
        """Compare a single expected resource against actual live state."""
        findings = []

        actual = self.actual.get_resource(expected.resource_id)

        # Check if resource is missing
        if actual is None:
            severity = DriftSeverity.CRITICAL if expected.managed_by_terraform else DriftSeverity.HIGH
            findings.append(DriftFinding(
                finding_id=self._next_finding_id(),
                drift_type=DriftType.MISSING_RESOURCE,
                severity=severity,
                resource_id=expected.resource_id,
                resource_type=expected.resource_type,
                cloud_provider=expected.cloud_provider,
                region=expected.region,
                description=f"Resource expected in Terraform state but not found in live cloud",
                expected_value=expected.to_dict(),
                actual_value=None,
                remediation=f"Re-apply Terraform to recreate missing resource: `terraform apply -target={expected.resource_type}.{expected.resource_id}`",
                auto_remediable=True,
            ))
            return findings

        # Check config hash — quick drift detection
        if expected.config_hash() == actual.config_hash():
            return []  # No drift

        # Deep field-by-field comparison
        findings.extend(self._deep_compare_config(expected, actual))
        return findings

    def _deep_compare_config(self, expected: NetworkResource, actual: NetworkResource) -> list[DriftFinding]:
        """Perform deep field-by-field config comparison."""
        findings = []

        def compare_dict(expected_dict: dict, actual_dict: dict, path: str = "") -> None:
            all_keys = set(expected_dict.keys()) | set(actual_dict.keys())
            for key in all_keys:
                field_path = f"{path}.{key}" if path else key
                exp_val = expected_dict.get(key)
                act_val = actual_dict.get(key)

                if exp_val != act_val:
                    # Determine severity
                    base_key = key.lower()
                    is_security_field = any(
                        sf in base_key for sf in [s.lower() for s in self.SECURITY_SENSITIVE_FIELDS]
                    )

                    # Extra check: 0.0.0.0/0 in actual ingress = CRITICAL security violation
                    is_security_violation = False
                    if is_security_field and isinstance(act_val, list):
                        for rule in act_val:
                            if isinstance(rule, dict) and rule.get("source") == "0.0.0.0/0":
                                is_security_violation = True
                                break

                    if is_security_violation:
                        severity = DriftSeverity.CRITICAL
                        drift_type = DriftType.SECURITY_VIOLATION
                        description = f"SECURITY VIOLATION: {field_path} contains public access rule (0.0.0.0/0) not present in expected state"
                        remediation = f"IMMEDIATE ACTION: Remove unauthorized public access rules from {expected.resource_id}.{field_path} and apply Terraform to restore expected state"
                    elif is_security_field:
                        severity = DriftSeverity.HIGH
                        drift_type = DriftType.FIREWALL_RULE_DRIFT
                        description = f"Security-sensitive field drifted: {field_path}"
                        remediation = f"Review and restore expected security configuration for {expected.resource_id}"
                    else:
                        severity = DriftSeverity.WARNING
                        drift_type = DriftType.CONFIG_MISMATCH
                        description = f"Configuration mismatch at {field_path}"
                        remediation = f"Run `terraform plan` to review and `terraform apply` to remediate {expected.resource_id}"

                    findings.append(DriftFinding(
                        finding_id=self._next_finding_id(),
                        drift_type=drift_type,
                        severity=severity,
                        resource_id=expected.resource_id,
                        resource_type=expected.resource_type,
                        cloud_provider=expected.cloud_provider,
                        region=expected.region,
                        description=description,
                        expected_value=exp_val,
                        actual_value=act_val,
                        field_path=field_path,
                        remediation=remediation,
                        auto_remediable=(severity in (DriftSeverity.WARNING, DriftSeverity.INFO)),
                    ))

                elif isinstance(exp_val, dict) and isinstance(act_val, dict):
                    compare_dict(exp_val, act_val, field_path)

        compare_dict(expected.config, actual.config)
        return findings

    def generate_remediation_plan(self, report: DriftReport) -> dict:
        """Generate a prioritised remediation plan from a drift report."""
        critical = [f for f in report.findings if f.severity == DriftSeverity.CRITICAL]
        high = [f for f in report.findings if f.severity == DriftSeverity.HIGH]
        warning = [f for f in report.findings if f.severity == DriftSeverity.WARNING]

        plan = {
            "report_id": report.report_id,
            "total_findings": len(report.findings),
            "immediate_actions": [
                {"finding_id": f.finding_id, "resource": f.resource_id, "action": f.remediation}
                for f in critical
            ],
            "high_priority_actions": [
                {"finding_id": f.finding_id, "resource": f.resource_id, "action": f.remediation}
                for f in high
            ],
            "standard_actions": [
                {"finding_id": f.finding_id, "resource": f.resource_id, "action": f.remediation}
                for f in warning
            ],
            "auto_remediable_count": sum(1 for f in report.findings if f.auto_remediable),
            "manual_review_required": sum(1 for f in report.findings if not f.auto_remediable),
        }
        return plan


# ── Demo / CLI ────────────────────────────────────────────────────────────────

def build_demo_environment() -> tuple[ExpectedStateStore, ActualStateProvider]:
    """Build a demo environment with expected and actual network state."""

    expected_store = ExpectedStateStore()
    actual_provider = ActualStateProvider()

    # Expected resources (Terraform desired state)
    sample_resources = [
        {
            "resource_id": "sg-app-tier-001",
            "resource_type": "aws_security_group",
            "cloud_provider": "AWS",
            "region": "eu-west-2",
            "config": {
                "name": "app-tier-sg",
                "description": "Security group for app tier",
                "ingress_rules": [
                    {"protocol": "tcp", "port": 443, "source": "10.0.0.0/8", "description": "Internal HTTPS"},
                    {"protocol": "tcp", "port": 8080, "source": "10.1.0.0/16", "description": "App LB traffic"},
                ],
                "egress_rules": [
                    {"protocol": "-1", "port": 0, "destination": "0.0.0.0/0", "description": "Allow all egress"},
                ],
            },
            "tags": {"ManagedBy": "terraform", "Environment": "production"},
        },
        {
            "resource_id": "rtb-private-001",
            "resource_type": "aws_route_table",
            "cloud_provider": "AWS",
            "region": "eu-west-2",
            "config": {
                "routes": [
                    {"destination": "0.0.0.0/0", "target": "tgw-0abc123def456", "description": "Default to TGW"},
                    {"destination": "192.168.0.0/16", "target": "vgw-0abc123def456", "description": "On-prem via VGW"},
                ],
                "associated_subnets": ["subnet-001", "subnet-002"],
            },
            "tags": {"ManagedBy": "terraform"},
        },
        {
            "resource_id": "gcp-fw-allow-internal-001",
            "resource_type": "google_compute_firewall",
            "cloud_provider": "GCP",
            "region": "europe-west2",
            "config": {
                "name": "allow-internal-traffic",
                "direction": "INGRESS",
                "priority": 1000,
                "allowed": [{"protocol": "tcp"}, {"protocol": "udp"}, {"protocol": "icmp"}],
                "source_ranges": ["10.10.0.0/24", "10.11.0.0/24"],
            },
            "tags": {"ManagedBy": "terraform"},
        },
        {
            "resource_id": "nacl-private-subnet-001",
            "resource_type": "aws_network_acl",
            "cloud_provider": "AWS",
            "region": "eu-west-2",
            "config": {
                "ingress_rules": [
                    {"rule_number": 100, "protocol": "tcp", "action": "allow", "cidr": "10.0.0.0/8", "port_range": "443-443"},
                    {"rule_number": 200, "protocol": "tcp", "action": "allow", "cidr": "10.0.0.0/8", "port_range": "1024-65535"},
                    {"rule_number": 32767, "protocol": "-1", "action": "deny", "cidr": "0.0.0.0/0", "port_range": "ALL"},
                ],
                "egress_rules": [
                    {"rule_number": 100, "protocol": "tcp", "action": "allow", "cidr": "0.0.0.0/0", "port_range": "443-443"},
                    {"rule_number": 32767, "protocol": "-1", "action": "deny", "cidr": "0.0.0.0/0", "port_range": "ALL"},
                ],
            },
            "tags": {"ManagedBy": "terraform"},
        },
    ]

    expected_store.load_from_dict(sample_resources)

    # Populate actual state (mostly matching, with some drift)
    for r in sample_resources:
        actual_provider.add_simulated_resource(NetworkResource(
            resource_id=r["resource_id"],
            resource_type=r["resource_type"],
            cloud_provider=CloudProvider(r["cloud_provider"]),
            region=r["region"],
            config=dict(r["config"]),
            tags=r.get("tags", {}),
        ))

    # Inject drift scenarios
    actual_provider.simulate_drift("sg-app-tier-001")          # Security group has extra SSH rule
    actual_provider.simulate_missing("nacl-private-subnet-001")  # NACL was deleted

    # Extra unmanaged resource
    actual_provider.simulate_extra_resource(NetworkResource(
        resource_id="sg-unmanaged-debug-999",
        resource_type="aws_security_group",
        cloud_provider=CloudProvider.AWS,
        region="eu-west-2",
        config={"name": "debug-sg", "ingress_rules": [{"protocol": "tcp", "port": 22, "source": "0.0.0.0/0"}]},
        managed_by_terraform=False,
    ))

    return expected_store, actual_provider


if __name__ == "__main__":
    print("=== Network Drift Detector Demo ===\n")

    expected, actual = build_demo_environment()
    detector = NetworkDriftDetector(expected, actual)

    report = detector.detect_drift()

    print(f"Report ID: {report.report_id}")
    print(f"Scan Time: {report.scan_timestamp}")
    print(f"Resources Scanned: {report.total_resources_scanned}")
    print(f"Drift-Free: {report.drift_free_resources}")
    print(f"Findings: {len(report.findings)}")
    print(f"Has Critical Drift: {report.has_critical_drift}")
    print(f"Has Security Violations: {report.has_security_violations}")
    print()

    for finding in report.findings:
        print(f"[{finding.severity.value:8}] {finding.finding_id} — {finding.drift_type.value}")
        print(f"           Resource: {finding.resource_id} ({finding.resource_type})")
        print(f"           {finding.description}")
        if finding.remediation:
            print(f"           Remediation: {finding.remediation}")
        print()

    print("--- Remediation Plan ---")
    plan = detector.generate_remediation_plan(report)
    print(json.dumps(plan, indent=2))
