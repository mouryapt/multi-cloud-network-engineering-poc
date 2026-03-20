"""
Tests for network_drift_detector.py — Multi-cloud network drift detection.
Coverage: 15+ test cases across expected state loading, drift detection,
security violation detection, remediation plan generation, and report validation.
"""

import pytest
import sys
import os

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from network_drift_detector import (
    NetworkDriftDetector,
    ExpectedStateStore,
    ActualStateProvider,
    NetworkResource,
    DriftFinding,
    DriftReport,
    DriftSeverity,
    DriftType,
    CloudProvider,
    build_demo_environment,
)


# ── Helpers ───────────────────────────────────────────────────────────────────

def make_resource(resource_id="sg-001", resource_type="aws_security_group",
                  cloud_provider=CloudProvider.AWS, region="eu-west-2",
                  config=None) -> NetworkResource:
    if config is None:
        config = {"name": "test-sg", "ingress_rules": [{"protocol": "tcp", "port": 443, "source": "10.0.0.0/8"}]}
    return NetworkResource(
        resource_id=resource_id,
        resource_type=resource_type,
        cloud_provider=cloud_provider,
        region=region,
        config=config,
    )


# ── Fixtures ──────────────────────────────────────────────────────────────────

@pytest.fixture
def clean_env():
    """Returns a clean expected store and actual provider with one matching resource."""
    expected = ExpectedStateStore()
    actual = ActualStateProvider()
    resource = make_resource()
    expected.load_from_dict([resource.to_dict()])
    actual.add_simulated_resource(resource)
    return expected, actual


@pytest.fixture
def demo_env():
    return build_demo_environment()


# ── ExpectedStateStore Tests ──────────────────────────────────────────────────

class TestExpectedStateStore:

    def test_load_from_dict_returns_count(self):
        store = ExpectedStateStore()
        resources = [make_resource(resource_id="r1").to_dict(), make_resource(resource_id="r2").to_dict()]
        loaded = store.load_from_dict(resources)
        assert loaded == 2

    def test_get_resource_by_id(self):
        store = ExpectedStateStore()
        store.load_from_dict([make_resource(resource_id="sg-test").to_dict()])
        resource = store.get("sg-test")
        assert resource is not None
        assert resource.resource_id == "sg-test"

    def test_get_nonexistent_returns_none(self):
        store = ExpectedStateStore()
        assert store.get("sg-nonexistent") is None

    def test_resource_ids_returns_set(self):
        store = ExpectedStateStore()
        store.load_from_dict([
            make_resource(resource_id="r1").to_dict(),
            make_resource(resource_id="r2").to_dict(),
        ])
        ids = store.resource_ids()
        assert "r1" in ids
        assert "r2" in ids


# ── NetworkResource Tests ─────────────────────────────────────────────────────

class TestNetworkResource:

    def test_config_hash_is_deterministic(self):
        r = make_resource()
        assert r.config_hash() == r.config_hash()

    def test_different_configs_produce_different_hashes(self):
        r1 = make_resource(config={"port": 443})
        r2 = make_resource(config={"port": 80})
        assert r1.config_hash() != r2.config_hash()

    def test_to_dict_includes_config_hash(self):
        r = make_resource()
        d = r.to_dict()
        assert "config_hash" in d

    def test_cloud_provider_is_enum(self):
        r = make_resource(cloud_provider=CloudProvider.AWS)
        assert r.cloud_provider == CloudProvider.AWS


# ── Drift Detection Tests ─────────────────────────────────────────────────────

class TestDriftDetection:

    def test_no_drift_returns_empty_findings(self, clean_env):
        expected, actual = clean_env
        detector = NetworkDriftDetector(expected, actual)
        report = detector.detect_drift()
        assert len(report.findings) == 0

    def test_missing_resource_detected(self):
        expected = ExpectedStateStore()
        actual = ActualStateProvider()
        resource = make_resource(resource_id="sg-missing")
        expected.load_from_dict([resource.to_dict()])
        actual.simulate_missing("sg-missing")
        detector = NetworkDriftDetector(expected, actual)
        report = detector.detect_drift()
        assert any(f.drift_type == DriftType.MISSING_RESOURCE for f in report.findings)

    def test_missing_resource_is_critical_severity(self):
        expected = ExpectedStateStore()
        actual = ActualStateProvider()
        resource = make_resource(resource_id="sg-critical")
        expected.load_from_dict([resource.to_dict()])
        actual.simulate_missing("sg-critical")
        detector = NetworkDriftDetector(expected, actual)
        report = detector.detect_drift()
        missing = [f for f in report.findings if f.drift_type == DriftType.MISSING_RESOURCE]
        assert missing[0].severity == DriftSeverity.CRITICAL

    def test_extra_resource_in_actual_detected(self):
        expected = ExpectedStateStore()
        actual = ActualStateProvider()
        expected.load_from_dict([make_resource(resource_id="sg-expected").to_dict()])
        actual.add_simulated_resource(make_resource(resource_id="sg-expected"))
        actual.simulate_extra_resource(make_resource(resource_id="sg-unmanaged-extra"))
        detector = NetworkDriftDetector(expected, actual)
        report = detector.detect_drift()
        extra = [f for f in report.findings if f.drift_type == DriftType.EXTRA_RESOURCE]
        assert len(extra) == 1
        assert extra[0].resource_id == "sg-unmanaged-extra"

    def test_config_mismatch_detected(self):
        expected = ExpectedStateStore()
        actual = ActualStateProvider()
        resource = make_resource(resource_id="sg-drift", config={"name": "test-sg", "port": 443})
        expected.load_from_dict([resource.to_dict()])
        # Actual has different config
        actual.add_simulated_resource(NetworkResource(
            resource_id="sg-drift",
            resource_type="aws_security_group",
            cloud_provider=CloudProvider.AWS,
            region="eu-west-2",
            config={"name": "test-sg", "port": 80},  # port changed
        ))
        detector = NetworkDriftDetector(expected, actual)
        report = detector.detect_drift()
        assert any(f.drift_type == DriftType.CONFIG_MISMATCH for f in report.findings)

    def test_security_violation_detected_on_public_ingress(self):
        expected = ExpectedStateStore()
        actual = ActualStateProvider()
        resource = make_resource(
            resource_id="sg-secure",
            config={"ingress_rules": [{"protocol": "tcp", "port": 443, "source": "10.0.0.0/8"}]}
        )
        expected.load_from_dict([resource.to_dict()])
        # Actual has unauthorized public SSH
        actual.add_simulated_resource(NetworkResource(
            resource_id="sg-secure",
            resource_type="aws_security_group",
            cloud_provider=CloudProvider.AWS,
            region="eu-west-2",
            config={"ingress_rules": [
                {"protocol": "tcp", "port": 443, "source": "10.0.0.0/8"},
                {"protocol": "tcp", "port": 22, "source": "0.0.0.0/0"},  # UNAUTHORIZED
            ]},
        ))
        detector = NetworkDriftDetector(expected, actual)
        report = detector.detect_drift()
        security_violations = [f for f in report.findings if f.drift_type == DriftType.SECURITY_VIOLATION]
        assert len(security_violations) > 0
        assert security_violations[0].severity == DriftSeverity.CRITICAL

    def test_has_critical_drift_property(self, demo_env):
        expected, actual = demo_env
        detector = NetworkDriftDetector(expected, actual)
        report = detector.detect_drift()
        # Demo env has injected drift (missing NACL + security group drift)
        assert report.has_critical_drift is True

    def test_has_security_violations_property(self, demo_env):
        expected, actual = demo_env
        detector = NetworkDriftDetector(expected, actual)
        report = detector.detect_drift()
        assert report.has_security_violations is True


# ── DriftReport Tests ─────────────────────────────────────────────────────────

class TestDriftReport:

    def test_report_summary_includes_severity_breakdown(self, demo_env):
        expected, actual = demo_env
        detector = NetworkDriftDetector(expected, actual)
        report = detector.detect_drift()
        summary = report.summary
        assert "severity_breakdown" in summary
        assert "total_findings" in summary

    def test_report_total_scanned_equals_expected_count(self):
        expected = ExpectedStateStore()
        actual = ActualStateProvider()
        resources = [make_resource(resource_id=f"sg-{i}") for i in range(5)]
        for r in resources:
            expected.load_from_dict([r.to_dict()])
            actual.add_simulated_resource(r)
        detector = NetworkDriftDetector(expected, actual)
        report = detector.detect_drift()
        assert report.total_resources_scanned == 5

    def test_drift_free_resources_counted_correctly(self):
        expected = ExpectedStateStore()
        actual = ActualStateProvider()
        resources = [make_resource(resource_id=f"sg-clean-{i}") for i in range(3)]
        for r in resources:
            expected.load_from_dict([r.to_dict()])
            actual.add_simulated_resource(r)
        detector = NetworkDriftDetector(expected, actual)
        report = detector.detect_drift()
        assert report.drift_free_resources == 3

    def test_report_has_unique_finding_ids(self, demo_env):
        expected, actual = demo_env
        detector = NetworkDriftDetector(expected, actual)
        report = detector.detect_drift()
        finding_ids = [f.finding_id for f in report.findings]
        assert len(finding_ids) == len(set(finding_ids))


# ── Remediation Plan Tests ────────────────────────────────────────────────────

class TestRemediationPlan:

    def test_remediation_plan_has_immediate_actions_for_critical(self, demo_env):
        expected, actual = demo_env
        detector = NetworkDriftDetector(expected, actual)
        report = detector.detect_drift()
        plan = detector.generate_remediation_plan(report)
        assert len(plan["immediate_actions"]) > 0

    def test_remediation_plan_structure(self, demo_env):
        expected, actual = demo_env
        detector = NetworkDriftDetector(expected, actual)
        report = detector.detect_drift()
        plan = detector.generate_remediation_plan(report)
        assert "immediate_actions" in plan
        assert "high_priority_actions" in plan
        assert "standard_actions" in plan
        assert "auto_remediable_count" in plan
        assert "manual_review_required" in plan

    def test_remediation_plan_total_matches_findings(self, demo_env):
        expected, actual = demo_env
        detector = NetworkDriftDetector(expected, actual)
        report = detector.detect_drift()
        plan = detector.generate_remediation_plan(report)
        total_in_plan = (
            len(plan["immediate_actions"]) +
            len(plan["high_priority_actions"]) +
            len(plan["standard_actions"])
        )
        assert total_in_plan == plan["total_findings"]
