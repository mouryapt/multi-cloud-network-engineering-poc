"""
Tests for zscaler_policy_manager.py — ZPA/ZIA policy management simulation.
Coverage: 15+ test cases across ZPA connector management, ZIA policy evaluation,
threat intelligence ingestion, and zero-trust posture validation.
"""

import pytest
import sys
import os

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from zscaler_policy_manager import (
    ZPAConnectorManager,
    ZPAAppConnector,
    ZPAApplicationSegment,
    ZIAPolicyManager,
    ZIAPolicy,
    ThreatIntelEntry,
    ZeroTrustPolicyValidator,
    ConnectorStatus,
    PolicyAction,
    ThreatCategory,
    build_demo_environment,
)


# ── Fixtures ──────────────────────────────────────────────────────────────────

@pytest.fixture
def zpa_manager():
    mgr = ZPAConnectorManager()
    # Register two AWS connectors
    mgr.register_connector(ZPAAppConnector(
        connector_id="conn-aws-001",
        name="aws-eu-west-2-connector-01",
        location="eu-west-2",
        cloud_provider="AWS",
        private_ip="10.0.10.5",
    ))
    mgr.register_connector(ZPAAppConnector(
        connector_id="conn-aws-002",
        name="aws-eu-west-2-connector-02",
        location="eu-west-2",
        cloud_provider="AWS",
        private_ip="10.0.10.6",
    ))
    mgr.register_connector(ZPAAppConnector(
        connector_id="conn-azure-001",
        name="azure-uk-south-connector-01",
        location="uk-south",
        cloud_provider="Azure",
        private_ip="10.1.10.5",
    ))
    return mgr


@pytest.fixture
def zia_manager():
    mgr = ZIAPolicyManager()
    mgr.add_policy(ZIAPolicy(
        policy_id="zia-block-malware",
        name="Block Malware",
        action=PolicyAction.BLOCK,
        threat_categories=[ThreatCategory.MALWARE, ThreatCategory.PHISHING],
        priority=10,
    ))
    mgr.add_policy(ZIAPolicy(
        policy_id="zia-block-c2",
        name="Block C2",
        action=PolicyAction.BLOCK,
        threat_categories=[ThreatCategory.COMMAND_AND_CONTROL],
        priority=20,
    ))
    mgr.add_policy(ZIAPolicy(
        policy_id="zia-block-social",
        name="Block Social Media",
        action=PolicyAction.BLOCK,
        url_categories=["SOCIAL_MEDIA"],
        user_groups=["standard-users"],
        priority=100,
    ))
    mgr.add_policy(ZIAPolicy(
        policy_id="zia-allow-devtools",
        name="Allow Developer Tools",
        action=PolicyAction.ALLOW,
        url_categories=["DEVELOPER_TOOLS"],
        user_groups=["engineers"],
        priority=50,
    ))
    return mgr


@pytest.fixture
def demo_env():
    return build_demo_environment()


# ── ZPA Connector Tests ───────────────────────────────────────────────────────

class TestZPAConnectorRegistration:

    def test_register_connector_adds_to_manager(self, zpa_manager):
        assert "conn-aws-001" in zpa_manager.connectors
        assert "conn-azure-001" in zpa_manager.connectors

    def test_register_three_connectors(self, zpa_manager):
        assert len(zpa_manager.connectors) == 3

    def test_connector_initial_status_is_unknown(self, zpa_manager):
        connector = zpa_manager.connectors["conn-aws-001"]
        assert connector.status == ConnectorStatus.UNKNOWN

    def test_connector_stores_cloud_provider(self, zpa_manager):
        assert zpa_manager.connectors["conn-aws-001"].cloud_provider == "AWS"
        assert zpa_manager.connectors["conn-azure-001"].cloud_provider == "Azure"


class TestZPAHealthChecks:

    def test_health_check_sets_online_status(self, zpa_manager):
        result = zpa_manager.simulate_health_check("conn-aws-001", latency_ms=10.0, status=ConnectorStatus.ONLINE)
        assert result["status"] == "ONLINE"
        assert result["health_status"] == "healthy"

    def test_health_check_high_latency_sets_warning(self, zpa_manager):
        result = zpa_manager.simulate_health_check("conn-aws-001", latency_ms=100.0)
        assert result["health_status"] == "warning"

    def test_health_check_critical_latency_sets_degraded(self, zpa_manager):
        result = zpa_manager.simulate_health_check("conn-aws-001", latency_ms=300.0)
        assert result["health_status"] == "critical"
        assert zpa_manager.connectors["conn-aws-001"].status == ConnectorStatus.DEGRADED

    def test_health_check_unknown_connector_returns_error(self, zpa_manager):
        result = zpa_manager.simulate_health_check("conn-nonexistent")
        assert result["success"] is False
        assert "not found" in result["error"]

    def test_get_healthy_connectors_after_checks(self, zpa_manager):
        zpa_manager.simulate_health_check("conn-aws-001", latency_ms=10.0, status=ConnectorStatus.ONLINE)
        zpa_manager.simulate_health_check("conn-aws-002", latency_ms=12.0, status=ConnectorStatus.ONLINE)
        zpa_manager.simulate_health_check("conn-azure-001", latency_ms=15.0, status=ConnectorStatus.ONLINE)
        healthy = zpa_manager.get_healthy_connectors()
        assert len(healthy) == 3

    def test_get_healthy_connectors_filtered_by_provider(self, zpa_manager):
        zpa_manager.simulate_health_check("conn-aws-001", latency_ms=10.0, status=ConnectorStatus.ONLINE)
        zpa_manager.simulate_health_check("conn-aws-002", latency_ms=10.0, status=ConnectorStatus.ONLINE)
        zpa_manager.simulate_health_check("conn-azure-001", latency_ms=10.0, status=ConnectorStatus.ONLINE)
        aws_healthy = zpa_manager.get_healthy_connectors(cloud_provider="AWS")
        assert len(aws_healthy) == 2

    def test_offline_connector_not_in_healthy_list(self, zpa_manager):
        zpa_manager.simulate_health_check("conn-aws-001", latency_ms=10.0, status=ConnectorStatus.ONLINE)
        zpa_manager.simulate_health_check("conn-aws-002", latency_ms=10.0, status=ConnectorStatus.OFFLINE)
        healthy = zpa_manager.get_healthy_connectors()
        healthy_ids = [c.connector_id for c in healthy]
        assert "conn-aws-002" not in healthy_ids


class TestZPAAppSegmentCoverage:

    def test_app_segment_coverage_with_healthy_connectors(self, zpa_manager):
        zpa_manager.register_app_segment(ZPAApplicationSegment(
            segment_id="seg-test",
            name="Test Segment",
            domain_names=["test.internal.local"],
            tcp_port_ranges=[(443, 443)],
            connector_group_ids=["conn-aws-001", "conn-aws-002"],
        ))
        zpa_manager.simulate_health_check("conn-aws-001", latency_ms=10.0, status=ConnectorStatus.ONLINE)
        zpa_manager.simulate_health_check("conn-aws-002", latency_ms=10.0, status=ConnectorStatus.ONLINE)
        coverage = zpa_manager.check_app_segment_coverage("seg-test")
        assert coverage["covered"] is True

    def test_app_segment_coverage_missing_returns_error(self, zpa_manager):
        result = zpa_manager.check_app_segment_coverage("seg-nonexistent")
        assert "error" in result
        assert result["covered"] is False


# ── ZIA Policy Tests ──────────────────────────────────────────────────────────

class TestZIAPolicyManagement:

    def test_policy_count(self, zia_manager):
        assert len(zia_manager.policies) == 4

    def test_social_media_blocked_for_standard_user(self, zia_manager):
        result = zia_manager.evaluate_url("https://facebook.com/feed", "standard-users")
        assert result["decision"] == "BLOCK"

    def test_developer_tools_allowed_for_engineers(self, zia_manager):
        result = zia_manager.evaluate_url("https://github.com/mouryapt", "engineers")
        assert result["decision"] == "ALLOW"

    def test_threat_intel_block_overrides_category(self, zia_manager):
        zia_manager.ingest_threat_intel([
            ThreatIntelEntry(
                indicator="malicious-domain.evil",
                indicator_type="DOMAIN",
                threat_category=ThreatCategory.MALWARE,
                confidence=0.99,
                source="test",
                first_seen="2026-01-01T00:00:00Z",
                last_seen="2026-03-20T00:00:00Z",
            )
        ])
        result = zia_manager.evaluate_url("https://malicious-domain.evil/payload", "engineers")
        assert result["decision"] == "BLOCK"
        assert result["threat_intel_match"] is True

    def test_policy_report_includes_block_count(self, zia_manager):
        report = zia_manager.generate_policy_report()
        assert report["block_policies"] >= 2
        assert report["total_policies"] == 4


class TestZIAThreatIntelIngestion:

    def test_ingest_new_indicators(self, zia_manager):
        entries = [
            ThreatIntelEntry(
                indicator="botnet.example.org",
                indicator_type="DOMAIN",
                threat_category=ThreatCategory.BOTNET,
                confidence=0.95,
                source="test-feed",
                first_seen="2026-01-01T00:00:00Z",
                last_seen="2026-03-20T00:00:00Z",
            )
        ]
        result = zia_manager.ingest_threat_intel(entries)
        assert result["added"] == 1
        assert result["total_indicators"] == 1

    def test_update_existing_indicator(self, zia_manager):
        entries = [
            ThreatIntelEntry(
                indicator="repeat.example.com",
                indicator_type="DOMAIN",
                threat_category=ThreatCategory.PHISHING,
                confidence=0.9,
                source="feed-1",
                first_seen="2026-01-01T00:00:00Z",
                last_seen="2026-03-01T00:00:00Z",
            )
        ]
        zia_manager.ingest_threat_intel(entries)
        entries[0].last_seen = "2026-03-20T00:00:00Z"
        result = zia_manager.ingest_threat_intel(entries)
        assert result["updated"] == 1


# ── Zero Trust Posture Validation Tests ───────────────────────────────────────

class TestZeroTrustPostureValidation:

    def test_demo_env_passes_posture_validation(self, demo_env):
        zpa_mgr, zia_mgr = demo_env
        validator = ZeroTrustPolicyValidator(zpa_mgr, zia_mgr)
        posture = validator.validate_full_posture()
        assert posture["overall_status"] in ("PASS", "WARN")
        assert posture["total_checks"] > 0

    def test_posture_fails_without_malware_policy(self):
        zpa_mgr = ZPAConnectorManager()
        zpa_mgr.register_connector(ZPAAppConnector(
            connector_id="c1", name="c1", location="eu-west-2",
            cloud_provider="AWS", private_ip="10.0.0.1",
        ))
        zpa_mgr.register_connector(ZPAAppConnector(
            connector_id="c2", name="c2", location="eu-west-2",
            cloud_provider="AWS", private_ip="10.0.0.2",
        ))
        zpa_mgr.simulate_health_check("c1", status=ConnectorStatus.ONLINE)
        zpa_mgr.simulate_health_check("c2", status=ConnectorStatus.ONLINE)
        zia_mgr = ZIAPolicyManager()  # No policies added
        validator = ZeroTrustPolicyValidator(zpa_mgr, zia_mgr)
        posture = validator.validate_full_posture()
        assert posture["critical_failures"] > 0
        assert posture["overall_status"] == "FAIL"
