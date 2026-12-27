"""
Unit tests for the Sentinel report validator.

Uses Python's standard unittest framework. Tests cover valid reports, missing fields,
invalid values, unsupported claims of successful remediation, and all 16 code review
corrections for standard-compliant validation.
"""

import json
import sys
import os
from unittest import TestCase

# Ensure the package is importable
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from sentinel.validator import validate_report, validate_report_file, main


class TestValidatorValidReports(TestCase):
    """Test that valid reports pass validation."""

    def test_valid_full_report(self):
        """A complete valid report should pass."""
        report = {
            "finding_id": "SENTINEL-001",
            "vulnerability_name": "SQL Injection in user login",
            "cwe_identifier": "CWE-89",
            "severity": "High",
            "status": "Confirmed",
            "affected_files": [
                {
                    "file_path": "app/routes.py",
                    "line_range": {"start": 45, "end": 52},
                }
            ],
            "evidence": [
                {
                    "type": "code",
                    "reference": "app/routes.py:48-50",
                    "description": "User input directly interpolated into SQL query without parameterization",
                }
            ],
            "root_cause": "Database query constructs SQL string by concatenating user input without using parameterized queries.",
            "impact": "Attacker can manipulate SQL queries by injecting malicious input, potentially accessing or modifying sensitive data.",
            "exploitation_scenario": "An attacker provides a crafted username like 'admin' OR '1'='1' during login, bypassing authentication.",
            "remediation": "Use parameterized queries or prepared statements with placeholders instead of string concatenation.",
            "verification_method": "Run the existing login tests with parameterized queries and verify no injection is possible.",
            "verification_results": [
                {
                    "method": "unit test",
                    "result": "pass",
                    "details": "All login tests pass with parameterized queries; injection attempts rejected.",
                }
            ],
            "recommendation": "block",
        }

        result = validate_report(report)
        self.assertTrue(result["valid"], f"Expected valid report, got errors: {result['errors']}")

    def test_valid_minimal_report(self):
        """A minimal valid report with only required fields should pass."""
        report = {
            "finding_id": "SENTINEL-002",
            "vulnerability_name": "Hardcoded API key",
            "severity": "Medium",
            "status": "Needs validation",
            "affected_files": [
                {
                    "file_path": "config/settings.py",
                    "line_range": {"start": 10, "end": 10},
                }
            ],
            "evidence": [
                {
                    "type": "config",
                    "reference": "config/settings.py:10",
                    "description": "API key found hardcoded in settings file",
                }
            ],
            "root_cause": "API key is stored directly in the configuration file instead of using environment variables.",
            "impact": "Anybody with access to the configuration file can obtain the API key and use it to access the associated service.",
            "remediation": "Move the API key to an environment variable and read it via os.environ.get().",
        }

        result = validate_report(report)
        self.assertTrue(result["valid"], f"Expected valid minimal report, got errors: {result['errors']}")


class TestValidatorMissingFields(TestCase):
    """Test that missing required fields are caught."""

    def test_missing_finding_id(self):
        """Missing or empty finding_id should be an error."""
        for report in [
            {"vulnerability_name": "Test vuln", "severity": "High", "status": "Confirmed",
             "affected_files": [{"file_path": "test.py", "line_range": {"start": 1, "end": 1}}],
             "evidence": [{"type": "code", "reference": "test.py:1", "description": "Test"}],
             "root_cause": "Test cause", "impact": "Test impact", "remediation": "Test remediation"},
            {"finding_id": "", "vulnerability_name": "Test vuln", "severity": "High", "status": "Confirmed",
             "affected_files": [{"file_path": "test.py", "line_range": {"start": 1, "end": 1}}],
             "evidence": [{"type": "code", "reference": "test.py:1", "description": "Test"}],
             "root_cause": "Test cause", "impact": "Test impact", "remediation": "Test remediation"},
        ]:
            result = validate_report(report)
            self.assertFalse(result["valid"])
            self.assertTrue(any("finding_id" in e for e in result["errors"]))

    def test_missing_severity(self):
        """Missing or empty severity should be an error."""
        report = {
            "finding_id": "SENTINEL-003",
            "vulnerability_name": "Test vuln",
            "status": "Confirmed",
            "affected_files": [{"file_path": "test.py", "line_range": {"start": 1, "end": 1}}],
            "evidence": [{"type": "code", "reference": "test.py:1", "description": "Test"}],
            "root_cause": "Test cause",
            "impact": "Test impact",
            "remediation": "Test remediation",
        }
        result = validate_report(report)
        self.assertFalse(result["valid"])
        self.assertTrue(any("severity" in e for e in result["errors"]))

    def test_missing_status(self):
        """Missing or empty status should be an error."""
        report = {
            "finding_id": "SENTINEL-004",
            "vulnerability_name": "Test vuln",
            "severity": "High",
            "affected_files": [{"file_path": "test.py", "line_range": {"start": 1, "end": 1}}],
            "evidence": [{"type": "code", "reference": "test.py:1", "description": "Test"}],
            "root_cause": "Test cause",
            "impact": "Test impact",
            "remediation": "Test remediation",
        }
        result = validate_report(report)
        self.assertFalse(result["valid"])
        self.assertTrue(any("status" in e for e in result["errors"]))

    def test_missing_affected_files(self):
        """Missing affected_files should be an error."""
        report = {
            "finding_id": "SENTINEL-005",
            "vulnerability_name": "Test vuln",
            "severity": "High",
            "status": "Confirmed",
            "evidence": [{"type": "code", "reference": "test.py:1", "description": "Test"}],
            "root_cause": "Test cause",
            "impact": "Test impact",
            "remediation": "Test remediation",
        }
        result = validate_report(report)
        self.assertFalse(result["valid"])
        self.assertTrue(any("affected_files" in e for e in result["errors"]))

    def test_missing_affected_files_wrong_type(self):
        """affected_files as string instead of list should be an error."""
        report = {
            "finding_id": "SENTINEL-005",
            "vulnerability_name": "Test vuln",
            "severity": "High",
            "status": "Confirmed",
            "affected_files": "not a list",
            "evidence": [{"type": "code", "reference": "test.py:1", "description": "Test"}],
            "root_cause": "Test cause",
            "impact": "Test impact",
            "remediation": "Test remediation",
        }
        result = validate_report(report)
        self.assertFalse(result["valid"])
        self.assertTrue(any("affected_files: expected list" in e for e in result["errors"]))

    def test_missing_evidence(self):
        """Missing evidence should be an error."""
        report = {
            "finding_id": "SENTINEL-006",
            "vulnerability_name": "Test vuln",
            "severity": "High",
            "status": "Confirmed",
            "affected_files": [{"file_path": "test.py", "line_range": {"start": 1, "end": 1}}],
            "root_cause": "Test cause",
            "impact": "Test impact",
            "remediation": "Test remediation",
        }
        result = validate_report(report)
        self.assertFalse(result["valid"])
        self.assertTrue(any("evidence" in e for e in result["errors"]))

    def test_missing_evidence_wrong_type(self):
        """evidence as string instead of list should be an error."""
        report = {
            "finding_id": "SENTINEL-006",
            "vulnerability_name": "Test vuln",
            "severity": "High",
            "status": "Confirmed",
            "affected_files": [{"file_path": "test.py", "line_range": {"start": 1, "end": 1}}],
            "root_cause": "Test cause",
            "impact": "Test impact",
            "remediation": "Test remediation",
            "evidence": "not a list",
        }
        result = validate_report(report)
        self.assertFalse(result["valid"])
        self.assertTrue(any("evidence: expected list" in e for e in result["errors"]))

    def test_missing_root_cause(self):
        """Missing or empty root_cause should be an error."""
        report = {
            "finding_id": "SENTINEL-007",
            "vulnerability_name": "Test vuln",
            "severity": "High",
            "status": "Confirmed",
            "affected_files": [{"file_path": "test.py", "line_range": {"start": 1, "end": 1}}],
            "evidence": [{"type": "code", "reference": "test.py:1", "description": "Test"}],
            "impact": "Test impact",
            "remediation": "Test remediation",
        }
        result = validate_report(report)
        self.assertFalse(result["valid"])
        self.assertIn("root_cause", result["errors"][0])

    def test_missing_impact(self):
        """Missing or empty impact should be an error."""
        report = {
            "finding_id": "SENTINEL-008",
            "vulnerability_name": "Test vuln",
            "severity": "High",
            "status": "Confirmed",
            "affected_files": [{"file_path": "test.py", "line_range": {"start": 1, "end": 1}}],
            "evidence": [{"type": "code", "reference": "test.py:1", "description": "Test"}],
            "root_cause": "Test cause",
            "remediation": "Test remediation",
        }
        result = validate_report(report)
        self.assertFalse(result["valid"])
        self.assertIn("impact", result["errors"][0])

    def test_missing_remediation(self):
        """Missing or empty remediation should be an error."""
        report = {
            "finding_id": "SENTINEL-009",
            "vulnerability_name": "Test vuln",
            "severity": "High",
            "status": "Confirmed",
            "affected_files": [{"file_path": "test.py", "line_range": {"start": 1, "end": 1}}],
            "evidence": [{"type": "code", "reference": "test.py:1", "description": "Test"}],
            "root_cause": "Test cause",
            "impact": "Test impact",
        }
        result = validate_report(report)
        self.assertFalse(result["valid"])
        self.assertIn("remediation", result["errors"][0])


class TestValidatorInvalidValues(TestCase):
    """Test that invalid field values are caught."""

    def test_invalid_severity(self):
        """Invalid severity should be an error."""
        report = {
            "finding_id": "SENTINEL-010",
            "vulnerability_name": "Test vuln",
            "severity": "Criticality",  # invalid
            "status": "Confirmed",
            "affected_files": [{"file_path": "test.py", "line_range": {"start": 1, "end": 1}}],
            "evidence": [{"type": "code", "reference": "test.py:1", "description": "Test"}],
            "root_cause": "Test cause",
            "impact": "Test impact",
            "remediation": "Test remediation",
        }
        result = validate_report(report)
        self.assertFalse(result["valid"])
        self.assertIn("Must be one of:", result["errors"][0])

    def test_invalid_status(self):
        """Invalid status should be an error."""
        report = {
            "finding_id": "SENTINEL-011",
            "vulnerability_name": "Test vuln",
            "severity": "High",
            "status": "Under review",  # invalid
            "affected_files": [{"file_path": "test.py", "line_range": {"start": 1, "end": 1}}],
            "evidence": [{"type": "code", "reference": "test.py:1", "description": "Test"}],
            "root_cause": "Test cause",
            "impact": "Test impact",
            "remediation": "Test remediation",
        }
        result = validate_report(report)
        self.assertFalse(result["valid"])
        self.assertIn("Must be one of:", result["errors"][0])

    def test_invalid_finding_id_format(self):
        """Invalid finding_id format should be an error."""
        report = {
            "finding_id": "INVALID-001",  # wrong prefix
            "vulnerability_name": "Test vuln",
            "severity": "High",
            "status": "Confirmed",
            "affected_files": [{"file_path": "test.py", "line_range": {"start": 1, "end": 1}}],
            "evidence": [{"type": "code", "reference": "test.py:1", "description": "Test"}],
            "root_cause": "Test cause",
            "impact": "Test impact",
            "remediation": "Test remediation",
        }
        result = validate_report(report)
        self.assertFalse(result["valid"])
        self.assertIn("SENTINEL-XXX", result["errors"][0])

    def test_invalid_finding_id_empty(self):
        """Empty finding_id should be an error."""
        report = {
            "finding_id": "",
            "vulnerability_name": "Test vuln",
            "severity": "High",
            "status": "Confirmed",
            "affected_files": [{"file_path": "test.py", "line_range": {"start": 1, "end": 1}}],
            "evidence": [{"type": "code", "reference": "test.py:1", "description": "Test"}],
            "root_cause": "Test cause",
            "impact": "Test impact",
            "remediation": "Test remediation",
        }
        result = validate_report(report)
        self.assertFalse(result["valid"])
        self.assertTrue(any("finding_id" in e for e in result["errors"]))

    def test_invalid_finding_id_number(self):
        """finding_id without SENTINEL prefix should be an error."""
        report = {
            "finding_id": "001",
            "vulnerability_name": "Test vuln",
            "severity": "High",
            "status": "Confirmed",
            "affected_files": [{"file_path": "test.py", "line_range": {"start": 1, "end": 1}}],
            "evidence": [{"type": "code", "reference": "test.py:1", "description": "Test"}],
            "root_cause": "Test cause",
            "impact": "Test impact",
            "remediation": "Test remediation",
        }
        result = validate_report(report)
        self.assertFalse(result["valid"])
        self.assertTrue(any("finding_id" in e for e in result["errors"]))

    def test_line_range_start_greater_than_end(self):
        """Line range where start > end should be an error."""
        report = {
            "finding_id": "SENTINEL-012",
            "vulnerability_name": "Test vuln",
            "severity": "High",
            "status": "Confirmed",
            "affected_files": [
                {
                    "file_path": "test.py",
                    "line_range": {"start": 50, "end": 10},
                }
            ],
            "evidence": [{"type": "code", "reference": "test.py:1", "description": "Test"}],
            "root_cause": "Test cause",
            "impact": "Test impact",
            "remediation": "Test remediation",
        }
        result = validate_report(report)
        self.assertFalse(result["valid"])
        self.assertIn("start (50) > end (10)", result["errors"][0])

    def test_affected_files_wrong_file_path_type(self):
        """file_path as integer should be an error."""
        report = {
            "finding_id": "SENTINEL-013",
            "vulnerability_name": "Test vuln",
            "severity": "High",
            "status": "Confirmed",
            "affected_files": [{"file_path": 123, "line_range": {"start": 1, "end": 1}}],
            "evidence": [{"type": "code", "reference": "test.py:1", "description": "Test"}],
            "root_cause": "Test cause",
            "impact": "Test impact",
            "remediation": "Test remediation",
        }
        result = validate_report(report)
        self.assertFalse(result["valid"])
        self.assertIn("missing or null file_path", result["errors"][0])

    def test_affected_files_empty_file_path(self):
        """Empty file_path should be an error."""
        report = {
            "finding_id": "SENTINEL-014",
            "vulnerability_name": "Test vuln",
            "severity": "High",
            "status": "Confirmed",
            "affected_files": [{"file_path": "", "line_range": {"start": 1, "end": 1}}],
            "evidence": [{"type": "code", "reference": "test.py:1", "description": "Test"}],
            "root_cause": "Test cause",
            "impact": "Test impact",
            "remediation": "Test remediation",
        }
        result = validate_report(report)
        self.assertFalse(result["valid"])
        self.assertIn("missing or null file_path", result["errors"][0])

    def test_evidence_missing_type(self):
        """Evidence item missing 'type' should be an error."""
        report = {
            "finding_id": "SENTINEL-015",
            "vulnerability_name": "Test vuln",
            "severity": "High",
            "status": "Confirmed",
            "affected_files": [{"file_path": "test.py", "line_range": {"start": 1, "end": 1}}],
            "evidence": [{"reference": "test.py:1", "description": "Test"}],
            "root_cause": "Test cause",
            "impact": "Test impact",
            "remediation": "Test remediation",
        }
        result = validate_report(report)
        self.assertFalse(result["valid"])
        self.assertIn("missing or null field 'type'", result["errors"][0])

    def test_evidence_missing_reference(self):
        """Evidence item missing 'reference' should be an error."""
        report = {
            "finding_id": "SENTINEL-016",
            "vulnerability_name": "Test vuln",
            "severity": "High",
            "status": "Confirmed",
            "affected_files": [{"file_path": "test.py", "line_range": {"start": 1, "end": 1}}],
            "evidence": [{"type": "code", "description": "Test"}],
            "root_cause": "Test cause",
            "impact": "Test impact",
            "remediation": "Test remediation",
        }
        result = validate_report(report)
        self.assertFalse(result["valid"])
        self.assertIn("missing or null field 'reference'", result["errors"][0])

    def test_evidence_missing_description(self):
        """Evidence item missing 'description' should be an error."""
        report = {
            "finding_id": "SENTINEL-017",
            "vulnerability_name": "Test vuln",
            "severity": "High",
            "status": "Confirmed",
            "affected_files": [{"file_path": "test.py", "line_range": {"start": 1, "end": 1}}],
            "evidence": [{"type": "code", "reference": "test.py:1"}],
            "root_cause": "Test cause",
            "impact": "Test impact",
            "remediation": "Test remediation",
        }
        result = validate_report(report)
        self.assertFalse(result["valid"])
        self.assertIn("missing or null field 'description'", result["errors"][0])

    def test_evidence_invalid_type(self):
        """Evidence item with invalid type should be an error."""
        report = {
            "finding_id": "SENTINEL-018",
            "vulnerability_name": "Test vuln",
            "severity": "High",
            "status": "Confirmed",
            "affected_files": [{"file_path": "test.py", "line_range": {"start": 1, "end": 1}}],
            "evidence": [{"type": "invalid_type", "reference": "test.py:1", "description": "Test"}],
            "root_cause": "Test cause",
            "impact": "Test impact",
            "remediation": "Test remediation",
        }
        result = validate_report(report)
        self.assertFalse(result["valid"])
        self.assertIn("invalid value 'invalid_type'", result["errors"][0])

    def test_evidence_all_valid_types(self):
        """All valid evidence types should pass."""
        finding_ids = {"code": "SENTINEL-003", "test": "SENTINEL-004", "log": "SENTINEL-005",
                      "config": "SENTINEL-006", "output": "SENTINEL-007", "screenshot": "SENTINEL-008"}
        for ev_type, fid in finding_ids.items():
            report = {
                "finding_id": fid,
                "vulnerability_name": "Test vuln",
                "severity": "High",
                "status": "Confirmed",
                "affected_files": [{"file_path": "test.py", "line_range": {"start": 1, "end": 1}}],
                "evidence": [{"type": ev_type, "reference": "test.py:1", "description": "Test"}],
                "root_cause": "Test cause",
                "impact": "Test impact",
                "remediation": "Test remediation",
            }
            result = validate_report(report)
            self.assertTrue(result["valid"], f"Valid type {ev_type} failed: {result['errors']}")


class TestValidatorRemediationClaims(TestCase):
    """Test remediation and verification validation."""

    def test_remediation_without_verification_warning(self):
        """Remediation without verification_results should produce a warning."""
        report = {
            "finding_id": "SENTINEL-019",
            "vulnerability_name": "Test vuln",
            "severity": "Medium",
            "status": "Confirmed",
            "affected_files": [{"file_path": "test.py", "line_range": {"start": 1, "end": 1}}],
            "evidence": [{"type": "code", "reference": "test.py:1", "description": "Test"}],
            "root_cause": "Test cause",
            "impact": "Test impact",
            "remediation": "Apply fix and retest",
            # no verification_results
        }

        result = validate_report(report)
        self.assertTrue(result["valid"])  # valid but with warning
        self.assertTrue(
            any("Remediation provided but no verification_results" in w for w in result["warnings"])
        )

    def test_remediation_without_verification_warning_severity_high(self):
        """Remediation without verification_results with High severity should produce warning."""
        report = {
            "finding_id": "SENTINEL-020",
            "vulnerability_name": "Test vuln",
            "severity": "High",
            "status": "Confirmed",
            "affected_files": [{"file_path": "test.py", "line_range": {"start": 1, "end": 1}}],
            "evidence": [{"type": "code", "reference": "test.py:1", "description": "Test"}],
            "root_cause": "Test cause",
            "impact": "Test impact",
            "remediation": "Apply fix",
        }
        result = validate_report(report)
        self.assertTrue(result["valid"])
        self.assertTrue(
            any("Remediation provided but no verification_results" in w for w in result["warnings"])
        )

    def test_verification_results_with_pass(self):
        """Verification results with result='pass' should be valid."""
        report = {
            "finding_id": "SENTINEL-021",
            "vulnerability_name": "Test vuln",
            "severity": "High",
            "status": "Confirmed",
            "affected_files": [{"file_path": "test.py", "line_range": {"start": 1, "end": 1}}],
            "evidence": [{"type": "code", "reference": "test.py:1", "description": "Test"}],
            "root_cause": "Test cause",
            "impact": "Test impact",
            "remediation": "Apply fix",
            "verification_results": [
                {
                    "method": "unit test",
                    "result": "pass",
                    "details": "All tests pass.",
                }
            ],
        }
        result = validate_report(report)
        self.assertTrue(result["valid"])

    def test_verification_results_with_fail(self):
        """Verification results with result='fail' should be valid."""
        report = {
            "finding_id": "SENTINEL-022",
            "vulnerability_name": "Test vuln",
            "severity": "High",
            "status": "Confirmed",
            "affected_files": [{"file_path": "test.py", "line_range": {"start": 1, "end": 1}}],
            "evidence": [{"type": "code", "reference": "test.py:1", "description": "Test"}],
            "root_cause": "Test cause",
            "impact": "Test impact",
            "remediation": "Apply fix",
            "verification_results": [
                {
                    "method": "manual review",
                    "result": "fail",
                    "details": "Fix did not resolve the issue.",
                }
            ],
        }
        result = validate_report(report)
        self.assertTrue(result["valid"])

    def test_verification_result_invalid_result_value(self):
        """Verification result with invalid result value should be an error."""
        report = {
            "finding_id": "SENTINEL-023",
            "vulnerability_name": "Test vuln",
            "severity": "High",
            "status": "Confirmed",
            "affected_files": [{"file_path": "test.py", "line_range": {"start": 1, "end": 1}}],
            "evidence": [{"type": "code", "reference": "test.py:1", "description": "Test"}],
            "root_cause": "Test cause",
            "impact": "Test impact",
            "remediation": "Apply fix",
            "verification_results": [
                {
                    "method": "unit test",
                    "result": "unknown",  # invalid
                }
            ],
        }
        result = validate_report(report)
        self.assertFalse(result["valid"])
        self.assertIn("invalid value 'unknown'", result["errors"][0])

    def test_verification_result_missing_method(self):
        """Verification result missing method should be an error."""
        report = {
            "finding_id": "SENTINEL-024",
            "vulnerability_name": "Test vuln",
            "severity": "High",
            "status": "Confirmed",
            "affected_files": [{"file_path": "test.py", "line_range": {"start": 1, "end": 1}}],
            "evidence": [{"type": "code", "reference": "test.py:1", "description": "Test"}],
            "root_cause": "Test cause",
            "impact": "Test impact",
            "remediation": "Apply fix",
            "verification_results": [
                {
                    "result": "pass",
                }
            ],
        }
        result = validate_report(report)
        self.assertFalse(result["valid"])
        self.assertIn("missing or null 'method'", result["errors"][0])

    def test_verification_result_empty_method(self):
        """Verification result with empty method should be an error."""
        report = {
            "finding_id": "SENTINEL-025",
            "vulnerability_name": "Test vuln",
            "severity": "High",
            "status": "Confirmed",
            "affected_files": [{"file_path": "test.py", "line_range": {"start": 1, "end": 1}}],
            "evidence": [{"type": "code", "reference": "test.py:1", "description": "Test"}],
            "root_cause": "Test cause",
            "impact": "Test impact",
            "remediation": "Apply fix",
            "verification_results": [
                {
                    "method": "",
                    "result": "pass",
                }
            ],
        }
        result = validate_report(report)
        self.assertFalse(result["valid"])
        self.assertTrue(any("method" in e and "missing or null" in e for e in result["errors"]))


class TestValidatorCriticalReleaseGate(TestCase):
    """Test Critical severity release recommendation enforcement."""

    def test_critical_with_allow_recommendation(self):
        """Critical finding with 'allow' recommendation should be an error."""
        report = {
            "finding_id": "SENTINEL-032",
            "vulnerability_name": "Critical RCE",
            "severity": "Critical",
            "status": "Confirmed",
            "affected_files": [{"file_path": "test.py", "line_range": {"start": 1, "end": 1}}],
            "evidence": [{"type": "code", "reference": "test.py:1", "description": "Test"}],
            "root_cause": "Test cause",
            "impact": "RCE",
            "remediation": "Fix it",
            "recommendation": "allow",
        }
        result = validate_report(report)
        self.assertFalse(result["valid"])
        self.assertIn("must have recommendation='block'", result["errors"][0])

    def test_critical_with_defer_recommendation(self):
        """Critical finding with 'defer' recommendation should be an error."""
        report = {
            "finding_id": "SENTINEL-033",
            "vulnerability_name": "Critical RCE",
            "severity": "Critical",
            "status": "Confirmed",
            "affected_files": [{"file_path": "test.py", "line_range": {"start": 1, "end": 1}}],
            "evidence": [{"type": "code", "reference": "test.py:1", "description": "Test"}],
            "root_cause": "Test cause",
            "impact": "RCE",
            "remediation": "Fix it",
            "recommendation": "defer",
        }
        result = validate_report(report)
        self.assertFalse(result["valid"])
        self.assertIn("must have recommendation='block'", result["errors"][0])

    def test_critical_with_block_recommendation(self):
        """Critical finding with 'block' recommendation should pass."""
        report = {
            "finding_id": "SENTINEL-034",
            "vulnerability_name": "Critical RCE",
            "severity": "Critical",
            "status": "Confirmed",
            "affected_files": [{"file_path": "test.py", "line_range": {"start": 1, "end": 1}}],
            "evidence": [{"type": "code", "reference": "test.py:1", "description": "Test"}],
            "root_cause": "Test cause",
            "impact": "RCE",
            "remediation": "Fix it",
            "recommendation": "block",
        }
        result = validate_report(report)
        self.assertTrue(result["valid"])

    def test_critical_missing_recommendation(self):
        """Critical finding without recommendation should be an error."""
        report = {
            "finding_id": "SENTINEL-035",
            "vulnerability_name": "Critical RCE",
            "severity": "Critical",
            "status": "Confirmed",
            "affected_files": [{"file_path": "test.py", "line_range": {"start": 1, "end": 1}}],
            "evidence": [{"type": "code", "reference": "test.py:1", "description": "Test"}],
            "root_cause": "Test cause",
            "impact": "RCE",
            "remediation": "Fix it",
        }
        result = validate_report(report)
        self.assertFalse(result["valid"])
        self.assertIn("requires recommendation in", result["errors"][0])

    def test_non_critical_allow_recommendation(self):
        """Non-Critical findings with 'allow' should pass."""
        report = {
            "finding_id": "SENTINEL-036",
            "vulnerability_name": "High severity issue",
            "severity": "High",
            "status": "Confirmed",
            "affected_files": [{"file_path": "test.py", "line_range": {"start": 1, "end": 1}}],
            "evidence": [{"type": "code", "reference": "test.py:1", "description": "Test"}],
            "root_cause": "Test cause",
            "impact": "Data leak",
            "remediation": "Fix it",
            "recommendation": "allow",
        }
        result = validate_report(report)
        self.assertTrue(result["valid"])


class TestValidatorRemediationVerificationGate(TestCase):
    """Test remediation verification enforcement."""

    def test_fixed_without_verification_fails(self):
        """Finding marked 'Fixed' without verification_results should be an error."""
        report = {
            "finding_id": "SENTINEL-040",
            "vulnerability_name": "Fixed but unverified",
            "severity": "High",
            "status": "Fixed",
            "affected_files": [{"file_path": "test.py", "line_range": {"start": 1, "end": 1}}],
            "evidence": [{"type": "code", "reference": "test.py:1", "description": "Test"}],
            "root_cause": "Test cause",
            "impact": "Test impact",
            "remediation": "Fixed the issue",
        }
        result = validate_report(report)
        self.assertFalse(result["valid"])
        self.assertIn("status is 'Fixed' but no verification_results", result["errors"][0])

    def test_fixed_with_verification_passes(self):
        """Finding marked 'Fixed' with verification_results should pass."""
        report = {
            "finding_id": "SENTINEL-041",
            "vulnerability_name": "Fixed and verified",
            "severity": "High",
            "status": "Fixed",
            "affected_files": [{"file_path": "test.py", "line_range": {"start": 1, "end": 1}}],
            "evidence": [{"type": "code", "reference": "test.py:1", "description": "Test"}],
            "root_cause": "Test cause",
            "impact": "Test impact",
            "remediation": "Fixed the issue",
            "verification_results": [
                {"method": "unit test", "result": "pass", "details": "All tests pass"}
            ],
        }
        result = validate_report(report)
        self.assertTrue(result["valid"])

    def test_confirmed_without_verification_warns(self):
        """Finding with 'Confirmed' status without verification should warn, not error."""
        report = {
            "finding_id": "SENTINEL-042",
            "vulnerability_name": "Proposed remediation",
            "severity": "High",
            "status": "Confirmed",
            "affected_files": [{"file_path": "test.py", "line_range": {"start": 1, "end": 1}}],
            "evidence": [{"type": "code", "reference": "test.py:1", "description": "Test"}],
            "root_cause": "Test cause",
            "impact": "Test impact",
            "remediation": "Proposed fix",
        }
        result = validate_report(report)
        self.assertTrue(result["valid"])  # Should pass but warn
        self.assertIn(
            "Remediation provided but no verification_results",
            result["warnings"][0]
        )

    def test_successful_remediation_claim_without_verification_fails(self):
        """Status 'Fixed' with remediation but no verification should fail."""
        report = {
            "finding_id": "SENTINEL-043",
            "vulnerability_name": "Claimed fixed",
            "severity": "High",
            "status": "Fixed",
            "affected_files": [{"file_path": "test.py", "line_range": {"start": 1, "end": 1}}],
            "evidence": [{"type": "code", "reference": "test.py:1", "description": "Test"}],
            "root_cause": "Test cause",
            "impact": "Test impact",
            "remediation": "Successfully fixed the vulnerability",
        }
        result = validate_report(report)
        self.assertFalse(result["valid"])
        self.assertIn("status is 'Fixed' but no verification_results", result["errors"][0])

    def test_needs_validation_without_verification_warns(self):
        """Status 'Needs validation' without verification should warn."""
        report = {
            "finding_id": "SENTINEL-044",
            "vulnerability_name": "Needs validation",
            "severity": "High",
            "status": "Needs validation",
            "affected_files": [{"file_path": "test.py", "line_range": {"start": 1, "end": 1}}],
            "evidence": [{"type": "code", "reference": "test.py:1", "description": "Test"}],
            "root_cause": "Test cause",
            "impact": "Test impact",
            "remediation": "Under review",
        }
        result = validate_report(report)
        self.assertTrue(result["valid"])  # Should pass but warn
        self.assertIn(
            "Remediation provided but no verification_results",
            result["warnings"][0]
        )


class TestValidatorCLI(TestCase):
    """Test the command-line interface."""

    def test_cli_valid_report(self):
        """Valid report via CLI should exit 0."""
        report = {
            "finding_id": "SENTINEL-021",
            "vulnerability_name": "Test vuln",
            "severity": "Low",
            "status": "Confirmed",
            "affected_files": [{"file_path": "test.py", "line_range": {"start": 1, "end": 1}}],
            "evidence": [{"type": "code", "reference": "test.py:1", "description": "Test"}],
            "root_cause": "Test cause",
            "impact": "Test impact",
            "remediation": "Test remediation",
        }

        # Pass report as JSON string argument
        result = main(json.dumps(report))
        self.assertEqual(result, 0)

    def test_cli_invalid_report(self):
        """Invalid report via CLI should exit 1."""
        report = {
            "finding_id": "BAD-ID",
            "vulnerability_name": "Test vuln",
            "severity": "InvalidSeverity",
            "status": "Confirmed",
            "affected_files": [{"file_path": "test.py", "line_range": {"start": 1, "end": 1}}],
            "evidence": [{"type": "code", "reference": "test.py:1", "description": "Test"}],
            "root_cause": "Test cause",
            "impact": "Test impact",
            "remediation": "Test remediation",
        }

        # Pass report as JSON string argument
        result = main(json.dumps(report))
        self.assertEqual(result, 1)

    def test_cli_invalid_json(self):
        """Invalid JSON should exit 1."""
        result = main("not valid json at all")
        self.assertEqual(result, 1)

    def test_cli_file_not_found(self):
        """Non-existent file should exit 1."""
        result = main("/nonexistent/report.json")
        self.assertEqual(result, 1)

    def test_cli_top_level_array(self):
        """CLI with JSON array should handle gracefully."""
        result = main("[1, 2, 3]")
        # Should not crash, should fail validation
        self.assertEqual(result, 1)


class TestValidatorMalformedInput(TestCase):
    """Test malformed input handling."""

    def test_top_level_array(self):
        """Top-level array should be handled gracefully."""
        result = validate_report(["not", "a", "report"])
        self.assertFalse(result["valid"])
        self.assertTrue(any("expected a dictionary" in e for e in result["errors"]))

    def test_top_level_string(self):
        """Top-level string should be handled gracefully."""
        result = validate_report("just a string")
        self.assertFalse(result["valid"])
        self.assertTrue(any("expected a dictionary" in e for e in result["errors"]))

    def test_top_level_number(self):
        """Top-level number should be handled gracefully."""
        result = validate_report(42)
        self.assertFalse(result["valid"])
        self.assertTrue(any("expected a dictionary" in e for e in result["errors"]))

    def test_top_level_null(self):
        """Top-level null should be handled gracefully."""
        result = validate_report(None)
        self.assertFalse(result["valid"])
        self.assertTrue(any("expected a dictionary" in e for e in result["errors"]))

    def test_top_level_boolean(self):
        """Top-level boolean should be handled gracefully."""
        result = validate_report(True)
        self.assertFalse(result["valid"])
        self.assertTrue(any("expected a dictionary" in e for e in result["errors"]))

    def test_missing_verification_result(self):
        """Report without verification_results field should be valid (no error, just warning)."""
        report = {
            "finding_id": "SENTINEL-050",
            "vulnerability_name": "Test vuln",
            "severity": "High",
            "status": "Confirmed",
            "affected_files": [{"file_path": "test.py", "line_range": {"start": 1, "end": 1}}],
            "evidence": [{"type": "code", "reference": "test.py:1", "description": "Test"}],
            "root_cause": "Test cause",
            "impact": "Test impact",
            "remediation": "Apply fix",
        }
        result = validate_report(report)
        self.assertTrue(result["valid"])  # No error, just warning for non-Fixed status

    def test_malformed_affected_files_nested(self):
        """Malformed nested structure in affected_files."""
        report = {
            "finding_id": "SENTINEL-051",
            "vulnerability_name": "Test vuln",
            "severity": "High",
            "status": "Confirmed",
            "affected_files": [{"file_path": "test.py", "line_range": "not a dict"}],
            "evidence": [{"type": "code", "reference": "test.py:1", "description": "Test"}],
            "root_cause": "Test cause",
            "impact": "Test impact",
            "remediation": "Test remediation",
        }
        result = validate_report(report)
        self.assertFalse(result["valid"])
        self.assertIn("line_range: expected dict", result["errors"][0])

    def test_malformed_evidence_nested(self):
        """Malformed nested structure in evidence."""
        report = {
            "finding_id": "SENTINEL-052",
            "vulnerability_name": "Test vuln",
            "severity": "High",
            "status": "Confirmed",
            "affected_files": [{"file_path": "test.py", "line_range": {"start": 1, "end": 1}}],
            "evidence": [{"type": "code", "reference": 123, "description": "Test"}],
            "root_cause": "Test cause",
            "impact": "Test impact",
            "remediation": "Test remediation",
        }
        result = validate_report(report)
        self.assertFalse(result["valid"])
        self.assertIn("missing or null field 'reference'", result["errors"][0])

    def test_unexpected_root_property(self):
        """Unexpected root-level property should be rejected per additionalProperties: false."""
        report = {
            "finding_id": "SENTINEL-053",
            "vulnerability_name": "Test vuln",
            "severity": "High",
            "status": "Confirmed",
            "affected_files": [{"file_path": "test.py", "line_range": {"start": 1, "end": 1}}],
            "evidence": [{"type": "code", "reference": "test.py:1", "description": "Test"}],
            "root_cause": "Test cause",
            "impact": "Test impact",
            "remediation": "Test remediation",
            "extra_field": "should be rejected",
        }
        result = validate_report(report)
        # Root-level additionalProperties: False rejects unknown properties
        self.assertFalse(result["valid"])
        self.assertIn("Unexpected root-level property", result["errors"][0])

    def test_unexpected_line_range_property(self):
        """Unexpected property in line_range should be rejected."""
        report = {
            "finding_id": "SENTINEL-054",
            "vulnerability_name": "Test vuln",
            "severity": "High",
            "status": "Confirmed",
            "affected_files": [{"file_path": "test.py", "line_range": {"start": 1, "end": 1, "unexpected": "field"}}],
            "evidence": [{"type": "code", "reference": "test.py:1", "description": "Test"}],
            "root_cause": "Test cause",
            "impact": "Test impact",
            "remediation": "Test remediation",
        }
        result = validate_report(report)
        self.assertFalse(result["valid"])
        self.assertIn("unexpected property", result["errors"][0])

    def test_missing_vulnerability_name(self):
        """Missing vulnerability_name should be an error."""
        report = {
            "finding_id": "SENTINEL-055",
            "severity": "High",
            "status": "Confirmed",
            "affected_files": [{"file_path": "test.py", "line_range": {"start": 1, "end": 1}}],
            "evidence": [{"type": "code", "reference": "test.py:1", "description": "Test"}],
            "root_cause": "Test cause",
            "impact": "Test impact",
            "remediation": "Apply fix",
        }
        result = validate_report(report)
        self.assertFalse(result["valid"])
        self.assertIn("vulnerability_name", result["errors"][0])

    def test_null_vulnerability_name(self):
        """Null vulnerability_name should be an error."""
        report = {
            "finding_id": "SENTINEL-056",
            "vulnerability_name": None,
            "severity": "High",
            "status": "Confirmed",
            "affected_files": [{"file_path": "test.py", "line_range": {"start": 1, "end": 1}}],
            "evidence": [{"type": "code", "reference": "test.py:1", "description": "Test"}],
            "root_cause": "Test cause",
            "impact": "Test impact",
            "remediation": "Apply fix",
        }
        result = validate_report(report)
        self.assertFalse(result["valid"])
        self.assertIn("vulnerability_name", result["errors"][0])

    def test_non_string_vulnerability_name(self):
        """Non-string vulnerability_name should be an error."""
        report = {
            "finding_id": "SENTINEL-057",
            "vulnerability_name": 123,
            "severity": "High",
            "status": "Confirmed",
            "affected_files": [{"file_path": "test.py", "line_range": {"start": 1, "end": 1}}],
            "evidence": [{"type": "code", "reference": "test.py:1", "description": "Test"}],
            "root_cause": "Test cause",
            "impact": "Test impact",
            "remediation": "Apply fix",
        }
        result = validate_report(report)
        self.assertFalse(result["valid"])
        self.assertIn("vulnerability_name", result["errors"][0])

    def test_empty_vulnerability_name(self):
        """Empty vulnerability_name should be an error."""
        report = {
            "finding_id": "SENTINEL-058",
            "vulnerability_name": "",
            "severity": "High",
            "status": "Confirmed",
            "affected_files": [{"file_path": "test.py", "line_range": {"start": 1, "end": 1}}],
            "evidence": [{"type": "code", "reference": "test.py:1", "description": "Test"}],
            "root_cause": "Test cause",
            "impact": "Test impact",
            "remediation": "Apply fix",
        }
        result = validate_report(report)
        self.assertFalse(result["valid"])
        self.assertIn("vulnerability_name", result["errors"][0])

    def test_whitespace_only_vulnerability_name(self):
        """Whitespace-only vulnerability_name should be an error."""
        report = {
            "finding_id": "SENTINEL-059",
            "vulnerability_name": "   ",
            "severity": "High",
            "status": "Confirmed",
            "affected_files": [{"file_path": "test.py", "line_range": {"start": 1, "end": 1}}],
            "evidence": [{"type": "code", "reference": "test.py:1", "description": "Test"}],
            "root_cause": "Test cause",
            "impact": "Test impact",
            "remediation": "Apply fix",
        }
        result = validate_report(report)
        self.assertFalse(result["valid"])
        self.assertIn("vulnerability_name", result["errors"][0])

    def test_empty_affected_files(self):
        """Empty affected_files list should be an error."""
        report = {
            "finding_id": "SENTINEL-060",
            "vulnerability_name": "Test vuln",
            "severity": "High",
            "status": "Confirmed",
            "affected_files": [],
            "evidence": [{"type": "code", "reference": "test.py:1", "description": "Test"}],
            "root_cause": "Test cause",
            "impact": "Test impact",
            "remediation": "Apply fix",
        }
        result = validate_report(report)
        self.assertFalse(result["valid"])
        self.assertIn("at least one file required", result["errors"][0])

    def test_empty_evidence(self):
        """Empty evidence list should be an error."""
        report = {
            "finding_id": "SENTINEL-061",
            "vulnerability_name": "Test vuln",
            "severity": "High",
            "status": "Confirmed",
            "affected_files": [{"file_path": "test.py", "line_range": {"start": 1, "end": 1}}],
            "evidence": [],
            "root_cause": "Test cause",
            "impact": "Test impact",
            "remediation": "Apply fix",
        }
        result = validate_report(report)
        self.assertFalse(result["valid"])
        self.assertIn("at least one evidence item", result["errors"][0])

    def test_report_schema_validate_report_invalid(self):
        """report_schema.validate_report() should actually reject invalid reports."""
        import sentinel.report_schema as sr
        report = {
            "finding_id": "BAD-ID",
            "vulnerability_name": "Test vuln",
            "severity": "InvalidSeverity",
            "status": "Confirmed",
            "affected_files": [{"file_path": "test.py", "line_range": {"start": 1, "end": 1}}],
            "evidence": [{"type": "code", "reference": "test.py:1", "description": "Test"}],
            "root_cause": "Test cause",
            "impact": "Test impact",
            "remediation": "Test remediation",
        }
        errors = sr.validate_report(report, sr.REPORT_SCHEMA)
        # Should return errors (not empty list unconditionally)
        self.assertIsInstance(errors, list)
        self.assertGreater(len(errors), 0)


if __name__ == "__main__":
    import unittest
    unittest.main()