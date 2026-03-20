#!/usr/bin/env python3
"""
Zscaler ZIA/ZPA Policy Manager — Simulation & Audit
Demonstrates zero-trust access policy management for 9NEXUS Cloud Network Engineer role.

Simulates:
- ZPA App Connector health checks and policy enforcement
- ZIA internet traffic category and threat policies
- Policy audit and compliance reporting
- Automated threat intelligence feed integration
"""

import json
import logging
import hashlib
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from typing import Optional
from enum import Enum

logging.basicConfig(level=logging.INFO, format="%(asctime)s  %(levelname)s  %(message)s")
logger = logging.getLogger(__name__)


# ── Enums ─────────────────────────────────────────────────────────────────────

class ConnectorStatus(str, Enum):
    ONLINE = "ONLINE"
    OFFLINE = "OFFLINE"
    DEGRADED = "DEGRADED"
    UNKNOWN = "UNKNOWN"


class PolicyAction(str, Enum):
    ALLOW = "ALLOW"
    BLOCK = "BLOCK"
    REDIRECT = "REDIRECT"
    INSPECT = "INSPECT"


class ThreatCategory(str, Enum):
    MALWARE = "MALWARE"
    PHISHING = "PHISHING"
    BOTNET = "BOTNET"
    CRYPTOMINING = "CRYPTOMINING"
    COMMAND_AND_CONTROL = "COMMAND_AND_CONTROL"
    DATA_EXFILTRATION = "DATA_EXFILTRATION"


# ── Data Classes ──────────────────────────────────────────────────────────────

@dataclass
class ZPAAppConnector:
    """Represents a Zscaler ZPA App Connector instance."""
    connector_id: str
    name: str
    location: str          # e.g., "aws-eu-west-2", "azure-uk-south"
    cloud_provider: str    # "AWS", "Azure", "GCP", "On-Premises"
    private_ip: str
    status: ConnectorStatus = ConnectorStatus.UNKNOWN
    latency_ms: Optional[float] = None
    app_segments: list = field(default_factory=list)
    last_health_check: Optional[str] = None

    def is_healthy(self) -> bool:
        return self.status == ConnectorStatus.ONLINE

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class ZPAApplicationSegment:
    """Represents a ZPA application segment (private app published via ZPA)."""
    segment_id: str
    name: str
    domain_names: list[str]
    tcp_port_ranges: list[tuple[int, int]]
    udp_port_ranges: list[tuple[int, int]] = field(default_factory=list)
    enabled: bool = True
    bypass_type: str = "NEVER"  # NEVER, ALWAYS, ON_NET
    health_check_type: str = "DEFAULT"
    connector_group_ids: list[str] = field(default_factory=list)


@dataclass
class ZIAPolicy:
    """Represents a Zscaler ZIA (Internet Access) policy rule."""
    policy_id: str
    name: str
    action: PolicyAction
    url_categories: list[str] = field(default_factory=list)
    threat_categories: list[ThreatCategory] = field(default_factory=list)
    source_ip_groups: list[str] = field(default_factory=list)
    destination_ip_groups: list[str] = field(default_factory=list)
    user_groups: list[str] = field(default_factory=list)
    departments: list[str] = field(default_factory=list)
    priority: int = 100
    enabled: bool = True
    description: str = ""


@dataclass
class ThreatIntelEntry:
    """Represents a threat intelligence feed entry."""
    indicator: str         # IP, domain, URL, or hash
    indicator_type: str    # "IP", "DOMAIN", "URL", "HASH"
    threat_category: ThreatCategory
    confidence: float      # 0.0 - 1.0
    source: str
    first_seen: str
    last_seen: str
    active: bool = True


@dataclass
class PolicyAuditResult:
    """Result of a policy audit check."""
    policy_id: str
    policy_name: str
    passed: bool
    findings: list[str] = field(default_factory=list)
    recommendations: list[str] = field(default_factory=list)
    severity: str = "INFO"  # INFO, WARNING, CRITICAL


# ── ZPA Connector Manager ─────────────────────────────────────────────────────

class ZPAConnectorManager:
    """
    Manages ZPA App Connector health, policy enforcement, and audit.
    Simulates the Zscaler Private Access connector management plane.
    """

    def __init__(self):
        self.connectors: dict[str, ZPAAppConnector] = {}
        self.app_segments: dict[str, ZPAApplicationSegment] = {}
        self._health_check_thresholds = {
            "latency_warning_ms": 50,
            "latency_critical_ms": 200,
            "min_healthy_connectors_per_location": 1,
        }

    def register_connector(self, connector: ZPAAppConnector) -> None:
        """Register a ZPA App Connector."""
        self.connectors[connector.connector_id] = connector
        logger.info(f"Registered ZPA connector: {connector.name} ({connector.cloud_provider}/{connector.location})")

    def register_app_segment(self, segment: ZPAApplicationSegment) -> None:
        """Register a ZPA Application Segment."""
        self.app_segments[segment.segment_id] = segment
        logger.info(f"Registered app segment: {segment.name} — {len(segment.domain_names)} domains")

    def simulate_health_check(self, connector_id: str, latency_ms: float = 15.0,
                              status: ConnectorStatus = ConnectorStatus.ONLINE) -> dict:
        """Simulate a health check response for a connector."""
        if connector_id not in self.connectors:
            return {"error": f"Connector {connector_id} not found", "success": False}

        connector = self.connectors[connector_id]
        connector.status = status
        connector.latency_ms = latency_ms
        connector.last_health_check = datetime.now(timezone.utc).isoformat()

        health_status = "healthy"
        if latency_ms > self._health_check_thresholds["latency_critical_ms"]:
            health_status = "critical"
            connector.status = ConnectorStatus.DEGRADED
        elif latency_ms > self._health_check_thresholds["latency_warning_ms"]:
            health_status = "warning"

        result = {
            "connector_id": connector_id,
            "connector_name": connector.name,
            "status": connector.status.value,
            "latency_ms": latency_ms,
            "health_status": health_status,
            "timestamp": connector.last_health_check,
            "success": True,
        }
        logger.info(f"Health check {connector.name}: {health_status} ({latency_ms}ms)")
        return result

    def get_healthy_connectors(self, cloud_provider: Optional[str] = None) -> list[ZPAAppConnector]:
        """Return list of healthy connectors, optionally filtered by cloud provider."""
        connectors = list(self.connectors.values())
        if cloud_provider:
            connectors = [c for c in connectors if c.cloud_provider == cloud_provider]
        return [c for c in connectors if c.is_healthy()]

    def check_app_segment_coverage(self, segment_id: str) -> dict:
        """
        Check if an app segment has sufficient healthy connector coverage.
        Returns coverage report.
        """
        if segment_id not in self.app_segments:
            return {"error": f"Segment {segment_id} not found", "covered": False}

        segment = self.app_segments[segment_id]
        assigned_connectors = [
            self.connectors[cid] for cid in segment.connector_group_ids
            if cid in self.connectors
        ]
        healthy_connectors = [c for c in assigned_connectors if c.is_healthy()]

        min_required = self._health_check_thresholds["min_healthy_connectors_per_location"]
        covered = len(healthy_connectors) >= min_required

        return {
            "segment_id": segment_id,
            "segment_name": segment.name,
            "total_connectors": len(assigned_connectors),
            "healthy_connectors": len(healthy_connectors),
            "min_required": min_required,
            "covered": covered,
            "domains": segment.domain_names,
        }

    def audit_connector_placement(self) -> list[PolicyAuditResult]:
        """Audit connector placement for redundancy and multi-cloud coverage."""
        results = []

        # Check: at least 2 connectors per cloud provider
        provider_counts: dict[str, list] = {}
        for conn in self.connectors.values():
            provider_counts.setdefault(conn.cloud_provider, []).append(conn)

        for provider, connectors in provider_counts.items():
            healthy = [c for c in connectors if c.is_healthy()]
            passed = len(healthy) >= 2
            result = PolicyAuditResult(
                policy_id=f"audit-connector-redundancy-{provider.lower()}",
                policy_name=f"Connector Redundancy — {provider}",
                passed=passed,
                severity="WARNING" if not passed else "INFO",
            )
            if not passed:
                result.findings.append(
                    f"{provider} has only {len(healthy)} healthy connector(s) — minimum 2 required for redundancy"
                )
                result.recommendations.append(
                    f"Deploy additional ZPA App Connector in {provider} to achieve HA"
                )
            results.append(result)

        # Check: connectors exist in both AWS and Azure for hybrid access
        for required_provider in ["AWS", "Azure"]:
            if required_provider not in provider_counts:
                results.append(PolicyAuditResult(
                    policy_id=f"audit-missing-provider-{required_provider.lower()}",
                    policy_name=f"Missing Connector — {required_provider}",
                    passed=False,
                    findings=[f"No ZPA connectors deployed in {required_provider}"],
                    recommendations=[f"Deploy ZPA App Connectors in {required_provider} for private app access"],
                    severity="CRITICAL",
                ))

        return results


# ── ZIA Policy Manager ────────────────────────────────────────────────────────

class ZIAPolicyManager:
    """
    Manages Zscaler ZIA (Internet Access) policies.
    Simulates internet traffic policy enforcement, category blocking, and threat intel integration.
    """

    def __init__(self):
        self.policies: dict[str, ZIAPolicy] = {}
        self.threat_intel_feed: list[ThreatIntelEntry] = []
        self._blocked_categories = set()
        self._blocked_threat_categories = set()

    def add_policy(self, policy: ZIAPolicy) -> None:
        """Add a ZIA policy rule."""
        self.policies[policy.policy_id] = policy
        if policy.action == PolicyAction.BLOCK:
            self._blocked_categories.update(policy.url_categories)
            self._blocked_threat_categories.update(policy.threat_categories)
        logger.info(f"Added ZIA policy: {policy.name} — action={policy.action.value}")

    def ingest_threat_intel(self, entries: list[ThreatIntelEntry]) -> dict:
        """Ingest threat intelligence entries and update blocking policies."""
        added = 0
        updated = 0
        for entry in entries:
            existing = next(
                (e for e in self.threat_intel_feed if e.indicator == entry.indicator),
                None
            )
            if existing:
                existing.last_seen = entry.last_seen
                existing.active = entry.active
                updated += 1
            else:
                self.threat_intel_feed.append(entry)
                added += 1

        result = {
            "ingested": len(entries),
            "added": added,
            "updated": updated,
            "total_indicators": len(self.threat_intel_feed),
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }
        logger.info(f"Threat intel ingested: {added} new, {updated} updated")
        return result

    def evaluate_url(self, url: str, user_group: str = "default") -> dict:
        """
        Evaluate whether a URL should be allowed or blocked based on ZIA policies.
        Returns the policy decision with matched rule details.
        """
        # Simulate URL categorisation
        category = self._categorize_url(url)
        is_threat = self._check_threat_intel(url)

        decision = PolicyAction.ALLOW
        matched_policy = None
        reason = "No matching block policy"

        # Check threat intel first (highest priority)
        if is_threat:
            decision = PolicyAction.BLOCK
            reason = "Matched threat intelligence feed"
            matched_policy = "threat-intel-block"
        else:
            # Check URL category policies (ordered by priority)
            sorted_policies = sorted(
                [p for p in self.policies.values() if p.enabled],
                key=lambda p: p.priority
            )
            for policy in sorted_policies:
                if category in policy.url_categories:
                    if user_group in policy.user_groups or not policy.user_groups:
                        decision = policy.action
                        matched_policy = policy.policy_id
                        reason = f"Matched policy: {policy.name}"
                        break

        return {
            "url": url,
            "category": category,
            "user_group": user_group,
            "decision": decision.value,
            "matched_policy": matched_policy,
            "reason": reason,
            "threat_intel_match": is_threat,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }

    def _categorize_url(self, url: str) -> str:
        """Simulate URL categorization."""
        url_lower = url.lower()
        if any(kw in url_lower for kw in ["malware", "phishing", "botnet", "c2", "evil"]):
            return "MALICIOUS"
        elif any(kw in url_lower for kw in ["facebook", "twitter", "instagram", "tiktok"]):
            return "SOCIAL_MEDIA"
        elif any(kw in url_lower for kw in ["gambling", "casino", "bet365"]):
            return "GAMBLING"
        elif any(kw in url_lower for kw in ["github", "gitlab", "stackoverflow", "docs"]):
            return "DEVELOPER_TOOLS"
        elif any(kw in url_lower for kw in ["youtube", "netflix", "streaming"]):
            return "STREAMING"
        return "GENERAL_BROWSING"

    def _check_threat_intel(self, indicator: str) -> bool:
        """Check if an indicator matches the threat intelligence feed."""
        for entry in self.threat_intel_feed:
            if entry.active and entry.indicator in indicator:
                return True
        return False

    def get_active_threat_indicators(self, threat_category: Optional[ThreatCategory] = None) -> list[ThreatIntelEntry]:
        """Return active threat intelligence indicators, optionally filtered by category."""
        entries = [e for e in self.threat_intel_feed if e.active]
        if threat_category:
            entries = [e for e in entries if e.threat_category == threat_category]
        return entries

    def generate_policy_report(self) -> dict:
        """Generate a summary report of current ZIA policies."""
        total = len(self.policies)
        enabled = sum(1 for p in self.policies.values() if p.enabled)
        block_policies = sum(1 for p in self.policies.values() if p.action == PolicyAction.BLOCK)
        allow_policies = sum(1 for p in self.policies.values() if p.action == PolicyAction.ALLOW)
        threat_indicators = len([e for e in self.threat_intel_feed if e.active])

        return {
            "total_policies": total,
            "enabled_policies": enabled,
            "block_policies": block_policies,
            "allow_policies": allow_policies,
            "active_threat_indicators": threat_indicators,
            "blocked_categories": list(self._blocked_categories),
            "report_timestamp": datetime.now(timezone.utc).isoformat(),
        }

    def audit_zero_trust_compliance(self) -> list[PolicyAuditResult]:
        """Audit ZIA policies for zero-trust compliance best practices."""
        results = []

        # Check: malware blocking policy exists
        has_malware_block = any(
            ThreatCategory.MALWARE in p.threat_categories and p.action == PolicyAction.BLOCK
            for p in self.policies.values()
        )
        results.append(PolicyAuditResult(
            policy_id="zia-audit-malware-block",
            policy_name="Malware Category Blocking",
            passed=has_malware_block,
            findings=[] if has_malware_block else ["No malware blocking policy found"],
            recommendations=[] if has_malware_block else ["Add ZIA policy to block MALWARE threat category"],
            severity="CRITICAL" if not has_malware_block else "INFO",
        ))

        # Check: phishing blocking policy exists
        has_phishing_block = any(
            ThreatCategory.PHISHING in p.threat_categories and p.action == PolicyAction.BLOCK
            for p in self.policies.values()
        )
        results.append(PolicyAuditResult(
            policy_id="zia-audit-phishing-block",
            policy_name="Phishing Category Blocking",
            passed=has_phishing_block,
            findings=[] if has_phishing_block else ["No phishing blocking policy found"],
            recommendations=[] if has_phishing_block else ["Add ZIA policy to block PHISHING threat category"],
            severity="CRITICAL" if not has_phishing_block else "INFO",
        ))

        # Check: threat intel feed is populated
        active_indicators = len([e for e in self.threat_intel_feed if e.active])
        has_threat_intel = active_indicators > 0
        results.append(PolicyAuditResult(
            policy_id="zia-audit-threat-intel",
            policy_name="Threat Intelligence Feed",
            passed=has_threat_intel,
            findings=[] if has_threat_intel else ["Threat intelligence feed is empty"],
            recommendations=[] if has_threat_intel else ["Integrate automated threat intelligence feed from ISAC, VirusTotal, or similar"],
            severity="WARNING" if not has_threat_intel else "INFO",
        ))

        # Check: C2 blocking
        has_c2_block = any(
            ThreatCategory.COMMAND_AND_CONTROL in p.threat_categories and p.action == PolicyAction.BLOCK
            for p in self.policies.values()
        )
        results.append(PolicyAuditResult(
            policy_id="zia-audit-c2-block",
            policy_name="Command & Control Blocking",
            passed=has_c2_block,
            findings=[] if has_c2_block else ["No C2 traffic blocking policy found"],
            recommendations=[] if has_c2_block else ["Add ZIA policy to block COMMAND_AND_CONTROL traffic"],
            severity="CRITICAL" if not has_c2_block else "INFO",
        ))

        return results


# ── Zero Trust Policy Validator ───────────────────────────────────────────────

class ZeroTrustPolicyValidator:
    """
    Validates overall zero-trust posture across ZPA and ZIA.
    Enforces zero-trust principles: never trust, always verify.
    """

    def __init__(self, zpa_manager: ZPAConnectorManager, zia_manager: ZIAPolicyManager):
        self.zpa = zpa_manager
        self.zia = zia_manager

    def validate_full_posture(self) -> dict:
        """Run full zero-trust posture validation across ZPA and ZIA."""
        zpa_audits = self.zpa.audit_connector_placement()
        zia_audits = self.zia.audit_zero_trust_compliance()

        all_audits = zpa_audits + zia_audits
        critical_failures = [a for a in all_audits if not a.passed and a.severity == "CRITICAL"]
        warnings = [a for a in all_audits if not a.passed and a.severity == "WARNING"]
        passed = [a for a in all_audits if a.passed]

        overall_status = "PASS"
        if critical_failures:
            overall_status = "FAIL"
        elif warnings:
            overall_status = "WARN"

        return {
            "overall_status": overall_status,
            "total_checks": len(all_audits),
            "passed": len(passed),
            "warnings": len(warnings),
            "critical_failures": len(critical_failures),
            "critical_issues": [
                {"id": a.policy_id, "name": a.policy_name, "findings": a.findings}
                for a in critical_failures
            ],
            "warning_issues": [
                {"id": a.policy_id, "name": a.policy_name, "findings": a.findings}
                for a in warnings
            ],
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }


# ── Demo / CLI ────────────────────────────────────────────────────────────────

def build_demo_environment() -> tuple[ZPAConnectorManager, ZIAPolicyManager]:
    """Build a demo ZPA/ZIA environment with sample connectors and policies."""

    # ZPA setup
    zpa = ZPAConnectorManager()

    zpa.register_connector(ZPAAppConnector(
        connector_id="conn-aws-001",
        name="aws-eu-west-2-connector-01",
        location="eu-west-2",
        cloud_provider="AWS",
        private_ip="10.0.10.5",
        app_segments=["seg-k8s-api", "seg-internal-apps"],
    ))
    zpa.register_connector(ZPAAppConnector(
        connector_id="conn-aws-002",
        name="aws-eu-west-2-connector-02",
        location="eu-west-2",
        cloud_provider="AWS",
        private_ip="10.0.10.6",
        app_segments=["seg-k8s-api", "seg-internal-apps"],
    ))
    zpa.register_connector(ZPAAppConnector(
        connector_id="conn-azure-001",
        name="azure-uk-south-connector-01",
        location="uk-south",
        cloud_provider="Azure",
        private_ip="10.1.10.5",
        app_segments=["seg-internal-apps"],
    ))

    # Run health checks
    zpa.simulate_health_check("conn-aws-001", latency_ms=12.0, status=ConnectorStatus.ONLINE)
    zpa.simulate_health_check("conn-aws-002", latency_ms=15.0, status=ConnectorStatus.ONLINE)
    zpa.simulate_health_check("conn-azure-001", latency_ms=22.0, status=ConnectorStatus.ONLINE)

    # Register app segments
    zpa.register_app_segment(ZPAApplicationSegment(
        segment_id="seg-k8s-api",
        name="Kubernetes API Access",
        domain_names=["k8s-api.internal.company.local"],
        tcp_port_ranges=[(6443, 6443)],
        connector_group_ids=["conn-aws-001", "conn-aws-002"],
    ))
    zpa.register_app_segment(ZPAApplicationSegment(
        segment_id="seg-internal-apps",
        name="Internal Applications",
        domain_names=["app1.internal.company.local", "app2.internal.company.local"],
        tcp_port_ranges=[(443, 443), (8080, 8080)],
        connector_group_ids=["conn-aws-001", "conn-aws-002", "conn-azure-001"],
    ))

    # ZIA setup
    zia = ZIAPolicyManager()

    zia.add_policy(ZIAPolicy(
        policy_id="zia-block-malware",
        name="Block Malware & Phishing",
        action=PolicyAction.BLOCK,
        threat_categories=[ThreatCategory.MALWARE, ThreatCategory.PHISHING, ThreatCategory.BOTNET],
        priority=10,
        description="Block all malware, phishing, and botnet traffic",
    ))

    zia.add_policy(ZIAPolicy(
        policy_id="zia-block-c2",
        name="Block C2 & Cryptomining",
        action=PolicyAction.BLOCK,
        threat_categories=[ThreatCategory.COMMAND_AND_CONTROL, ThreatCategory.CRYPTOMINING],
        priority=20,
        description="Block command-and-control and cryptomining traffic",
    ))

    zia.add_policy(ZIAPolicy(
        policy_id="zia-block-social",
        name="Block Social Media",
        action=PolicyAction.BLOCK,
        url_categories=["SOCIAL_MEDIA"],
        user_groups=["standard-users"],
        priority=100,
        description="Block social media for standard users",
    ))

    zia.add_policy(ZIAPolicy(
        policy_id="zia-allow-devtools",
        name="Allow Developer Tools",
        action=PolicyAction.ALLOW,
        url_categories=["DEVELOPER_TOOLS"],
        user_groups=["engineers"],
        priority=50,
        description="Allow developer tools and documentation for engineering teams",
    ))

    # Ingest sample threat intel
    zia.ingest_threat_intel([
        ThreatIntelEntry(
            indicator="malware-c2.example.com",
            indicator_type="DOMAIN",
            threat_category=ThreatCategory.COMMAND_AND_CONTROL,
            confidence=0.98,
            source="ISAC-Feed",
            first_seen="2026-01-15T00:00:00Z",
            last_seen="2026-03-19T00:00:00Z",
        ),
        ThreatIntelEntry(
            indicator="198.51.100.100",
            indicator_type="IP",
            threat_category=ThreatCategory.BOTNET,
            confidence=0.92,
            source="VirusTotal",
            first_seen="2026-02-01T00:00:00Z",
            last_seen="2026-03-18T00:00:00Z",
        ),
        ThreatIntelEntry(
            indicator="phishing-login.example.net",
            indicator_type="DOMAIN",
            threat_category=ThreatCategory.PHISHING,
            confidence=0.99,
            source="PhishTank",
            first_seen="2026-03-10T00:00:00Z",
            last_seen="2026-03-20T00:00:00Z",
        ),
    ])

    return zpa, zia


if __name__ == "__main__":
    print("=== Zscaler ZPA/ZIA Policy Manager Demo ===\n")

    zpa_mgr, zia_mgr = build_demo_environment()
    validator = ZeroTrustPolicyValidator(zpa_mgr, zia_mgr)

    # Show ZPA connector health
    print("--- ZPA Connector Health ---")
    healthy = zpa_mgr.get_healthy_connectors()
    print(f"Healthy connectors: {len(healthy)}")
    for c in healthy:
        print(f"  {c.name} ({c.cloud_provider}) — {c.latency_ms}ms")

    # Check app segment coverage
    print("\n--- App Segment Coverage ---")
    for seg_id in ["seg-k8s-api", "seg-internal-apps"]:
        coverage = zpa_mgr.check_app_segment_coverage(seg_id)
        status = "COVERED" if coverage["covered"] else "UNCOVERED"
        print(f"  {coverage['segment_name']}: {status} ({coverage['healthy_connectors']}/{coverage['total_connectors']} healthy)")

    # Evaluate some URLs
    print("\n--- ZIA URL Evaluation ---")
    test_urls = [
        ("https://github.com/mouryapt", "engineers"),
        ("https://facebook.com/feed", "standard-users"),
        ("https://malware-c2.example.com/beacon", "standard-users"),
        ("https://youtube.com/watch", "standard-users"),
    ]
    for url, user_group in test_urls:
        result = zia_mgr.evaluate_url(url, user_group)
        print(f"  [{result['decision']:5}] {url[:50]} ({user_group}) — {result['reason']}")

    # Generate ZIA report
    print("\n--- ZIA Policy Report ---")
    report = zia_mgr.generate_policy_report()
    print(json.dumps(report, indent=2))

    # Full zero-trust posture
    print("\n--- Zero Trust Posture Validation ---")
    posture = validator.validate_full_posture()
    print(f"Overall Status: {posture['overall_status']}")
    print(f"Checks: {posture['passed']}/{posture['total_checks']} passed")
    if posture["critical_issues"]:
        print("Critical Issues:")
        for issue in posture["critical_issues"]:
            print(f"  - {issue['name']}: {issue['findings']}")
