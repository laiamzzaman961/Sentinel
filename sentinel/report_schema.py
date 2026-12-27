"""
JSON Schema for Sentinel security reports (structural definition only).
Defines the expected report structure but validation is enforced by
sentinel.validator using only Python standard library.

The schema is kept for reference/documentation. Actual validation
happens in sentinel.validator.validate_report() which uses only
Python standard library features.
"""

from typing import Any, Dict, List


REPORT_SCHEMA: Dict[str, Any] = {
    "$schema": "http://json-schema.org/draft-07/schema#",
    "title": "Sentinel Security Report",
    "type": "object",
    "additionalProperties": False,
    "required": [
        "finding_id",
        "vulnerability_name",
        "severity",
        "status",
        "affected_files",
        "evidence",
        "root_cause",
        "impact",
        "remediation",
    ],
    "properties": {
        "finding_id": {
            "type": "string",
            "description": "Unique identifier for the finding (e.g., SENTINEL-001)",
            "pattern": "^SENTINEL-\\d{3,}$",
        },
        "vulnerability_name": {
            "type": "string",
            "minLength": 1,
            "description": "Human-readable name of the vulnerability",
        },
        "cwe_identifier": {
            "type": "string",
            "description": "CWE identifier when applicable (e.g., CWE-89 for SQL injection)",
            "pattern": "^CWE-\\d{2,4}$",
        },
        "severity": {
            "type": "string",
            "description": "Severity level of the finding",
            "enum": ["Critical", "High", "Medium", "Low", "Informational"],
        },
        "status": {
            "type": "string",
            "description": "Current status of the finding",
            "enum": ["Confirmed", "Needs validation", "Rejected", "Fixed", "Accepted risk"],
        },
        "affected_files": {
            "type": "array",
            "minItems": 1,
            "items": {
                "type": "object",
                "properties": {
                    "file_path": {
                        "type": "string",
                        "description": "Path to the affected file (relative or absolute)",
                    },
                    "line_range": {
                        "type": "object",
                        "properties": {
                            "start": {
                                "type": "integer",
                                "description": "Starting line number (1-indexed)",
                            },
                            "end": {
                                "type": "integer",
                                "description": "Ending line number (1-indexed)",
                            },
                        },
                        "required": ["start", "end"],
                        "additionalProperties": False,
                    },
                },
                "required": ["file_path", "line_range"],
                "additionalProperties": False,
            },
            "description": "List of affected files with line ranges",
        },
        "evidence": {
            "type": "array",
            "minItems": 1,
            "items": {
                "type": "object",
                "properties": {
                    "type": {
                        "type": "string",
                        "enum": ["code", "test", "log", "config", "output", "screenshot"],
                        "description": "Type of evidence",
                    },
                    "reference": {
                        "type": "string",
                        "description": "Path, identifier, or excerpt referencing the evidence",
                    },
                    "description": {
                        "type": "string",
                        "description": "Description of what the evidence shows",
                    },
                },
                "required": ["type", "reference", "description"],
                "additionalProperties": False,
            },
            "description": "Evidence supporting the finding. At least one evidence item required.",
        },
        "root_cause": {
            "type": "string",
            "minLength": 1,
            "description": "Root cause of the vulnerability",
        },
        "impact": {
            "type": "string",
            "minLength": 1,
            "description": "Security impact of the vulnerability",
        },
        "exploitation_scenario": {
            "type": "string",
            "description": "How the vulnerability could be exploited",
        },
        "remediation": {
            "type": "string",
            "minLength": 1,
            "description": "Recommended remediation for the vulnerability",
        },
        "verification_method": {
            "type": "string",
            "description": "How the remediation will be verified",
        },
        "verification_results": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "method": {
                        "type": "string",
                        "description": "Verification method used",
                    },
                    "result": {
                        "type": "string",
                        "enum": ["pass", "fail", "inconclusive"],
                        "description": "Verification result",
                    },
                    "details": {
                        "type": "string",
                        "description": "Details of the verification run",
                    },
                },
                "required": ["method", "result"],
                "additionalProperties": False,
            },
            "description": "Verification results for remediation claims",
        },
        "recommendation": {
            "type": "string",
            "enum": ["block", "allow", "defer"],
            "description": "Release recommendation based on findings",
        },
    },
    "if": {
        "properties": {
            "severity": {"enum": ["Critical"]}
        },
        "then": {
            "properties": {
                "recommendation": {
                    "type": "string",
                    "enum": ["block"],
                    "description": "Critical vulns must block release",
                }
            },
            "required": ["recommendation"],
        },
    },
    }


def load_schema(path: str) -> Dict[str, Any]:
    """Load a JSON schema from a file path."""
    import json

    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def validate_report(report: Dict[str, Any], schema: Dict[str, Any]) -> List[str]:
    """
    Validate a security report against the schema.

    Returns a list of error messages. An empty list means the report is valid.
    This function does NOT determine whether every vulnerability is genuine;
    it only enforces report integrity and verifiable evidence requirements.

    Delegates to sentinel.validator.validate_report() for actual validation,
    ensuring consistency between schema definition and runtime enforcement.
    """
    from sentinel.validator import validate_report as _validator_validate

    result = _validator_validate(report)
    # Return errors from the standard library validator
    return result["errors"]


def get_schema_properties() -> Dict[str, Any]:
    """Return the report schema properties."""
    return REPORT_SCHEMA


def write_schema(path: str) -> None:
    """Write the schema to a JSON file."""
    import json

    with open(path, "w", encoding="utf-8") as f:
        json.dump(REPORT_SCHEMA, f, indent=2)
        f.write("\n")


VALID_SEVERITIES = {"Critical", "High", "Medium", "Low", "Informational"}
VALID_STATUSES = {"Confirmed", "Needs validation", "Rejected", "Fixed", "Accepted risk"}
VALID_EVIDENCE_TYPES = {"code", "test", "log", "config", "output", "screenshot"}
VALID_RECOMMENDATIONS = {"block", "allow", "defer"}

REQUIRED_REPORT_FIELDS = [
    "finding_id",
    "vulnerability_name",
    "severity",
    "status",
    "affected_files",
    "evidence",
    "root_cause",
    "impact",
    "remediation",
]