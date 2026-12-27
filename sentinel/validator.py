"""
Sentinel Report Validator

Validates Sentinel security reports against the defined schema.
Enforces report integrity and verifiable evidence requirements.
Does NOT determine whether every vulnerability is genuine.

Exit codes:
    0 - Report is valid
    1 - Report is invalid
"""

import sys
import json
import re
from typing import Any, Dict, List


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


def validate_report(report: Any) -> Dict[str, Any]:
    """
    Validate a security report against the schema.

    Returns a dict with:
        - 'valid': bool indicating if the report is valid
        - 'errors': list of error messages (empty if valid)
        - 'warnings': list of warning messages

    This function enforces report integrity and verifiable evidence requirements
    but does NOT determine whether every vulnerability is genuine.
    It safely handles malformed input without raising unexpected exceptions.
    """

    errors: List[str] = []
    warnings: List[str] = []

    # Correction 1: Validate that the top-level report is a dictionary
    # and reject unexpected properties (schema has additionalProperties: False)
    if not isinstance(report, dict):
        errors.append("Invalid report: expected a dictionary object")
        return {"valid": False, "errors": errors, "warnings": warnings}

    # Root-level additionalProperties: False — reject keys not in schema properties
    # List all valid root-level property names from REPORT_SCHEMA["properties"]
    schema_properties = {
        "finding_id", "vulnerability_name", "cwe_identifier", "severity",
        "status", "affected_files", "evidence", "root_cause", "impact",
        "exploitation_scenario", "remediation", "verification_method",
        "verification_results", "recommendation",
    }
    for key in report:
        if key not in schema_properties:
            errors.append(f"Unexpected root-level property: '{key}'")

    # Correction 2: Enforce correct data types for all fields

    # Correction 4: Validate vulnerability_name as a non-empty string
    vulnerability_name = report.get("vulnerability_name")
    if not isinstance(vulnerability_name, str):
        errors.append("Missing or empty required field: vulnerability_name")
    elif vulnerability_name.strip() == "":
        errors.append("Missing or empty required field: vulnerability_name")

    # Correction 3: Validate finding_id as a non-empty string before applying regex
    finding_id = report.get("finding_id")
    if not isinstance(finding_id, str) or finding_id.strip() == "":
        errors.append("Missing or empty required field: finding_id")
    elif not re.match(r"^SENTINEL-\d{3,}$", finding_id):
        errors.append(
            f"Invalid finding_id format: {finding_id}. "
            f"Expected pattern: SENTINEL-XXX (at least 3 digits)"
        )

    # Correction 4: Validate severity as a string before enum comparison
    severity = report.get("severity")
    if not isinstance(severity, str) or severity.strip() == "":
        errors.append("Missing or empty required field: severity")
    elif severity not in VALID_SEVERITIES:
        errors.append(
            f"Invalid severity: {severity}. "
            f"Must be one of: {', '.join(sorted(VALID_SEVERITIES))}"
        )

    # Correction 4 (continued): Validate status as a string before enum comparison
    status = report.get("status")
    if not isinstance(status, str) or status.strip() == "":
        errors.append("Missing or empty required field: status")
    elif status not in VALID_STATUSES:
        errors.append(
            f"Invalid status: {status}. "
            f"Must be one of: {', '.join(sorted(VALID_STATUSES))}"
        )

    # Validate affected_files (Correction 7: require correct array type + Correction 2: non-empty)
    affected_files = report.get("affected_files")
    if affected_files is None:
        errors.append("Missing required field: affected_files (at least one file required)")
        affected_files = []
    elif not isinstance(affected_files, list):
        errors.append(f"affected_files: expected list, got {type(affected_files).__name__}")
        affected_files = []
    elif len(affected_files) == 0:
        errors.append("affected_files: at least one file required (empty list not allowed)")
    # Always ensure affected_files is a list for iteration
    if not isinstance(affected_files, list):
        affected_files = []
    for i, af in enumerate(affected_files):
            if not isinstance(af, dict):
                errors.append(f"affected_files[{i}]: expected dict, got {type(af).__name__}")
                continue
            # Correction 5: Require file_path to be a non-empty string
            file_path = af.get("file_path")
            if not isinstance(file_path, str) or file_path.strip() == "":
                errors.append(f"affected_files[{i}]: missing or null file_path")
            # Validate line_range (Correction 2: additionalProperties enforcement)
            line_range = af.get("line_range")
            if not isinstance(line_range, dict):
                errors.append(f"affected_files[{i}].line_range: expected dict, got {type(line_range).__name__}")
            else:
                # Correction 2: Reject unexpected properties in line_range
                known_line_keys = {"start", "end"}
                for key in line_range:
                    if key not in known_line_keys:
                        errors.append(f"affected_files[{i}].line_range: unexpected property '{key}'")

                # Correction 4: Integer validation - reject booleans
                start = line_range.get("start")
                end = line_range.get("end")
                if start is None or isinstance(start, bool) or not isinstance(start, int):
                    errors.append(f"affected_files[{i}].line_range.start: missing or invalid integer")
                if end is None or isinstance(end, bool) or not isinstance(end, int):
                    errors.append(f"affected_files[{i}].line_range.end: missing or invalid integer")
                if isinstance(start, int) and isinstance(end, int) and start > end:
                    errors.append(
                        f"affected_files[{i}].line_range: start ({start}) > end ({end})"
                    )

    # Validate evidence (Correction 6: require reference and description as non-empty strings, Correction 2: non-empty array)
    evidence = report.get("evidence")
    if evidence is None:
        errors.append("Missing required field: evidence (at least one evidence item required)")
        evidence = []
    elif not isinstance(evidence, list):
        errors.append(f"evidence: expected list, got {type(evidence).__name__}")
        evidence = []
    elif len(evidence) == 0:
        errors.append("evidence: at least one evidence item required (empty list not allowed)")
    # Always ensure evidence is a list for iteration
    if not isinstance(evidence, list):
        evidence = []
    else:
        for i, ev in enumerate(evidence):
            if not isinstance(ev, dict):
                errors.append(f"evidence[{i}]: expected dict, got {type(ev).__name__}")
                continue
            # Validate type enum
            ev_type = ev.get("type")
            if not isinstance(ev_type, str) or ev_type.strip() == "":
                errors.append(f"evidence[{i}]: missing or null field 'type'")
            elif ev_type not in VALID_EVIDENCE_TYPES:
                errors.append(
                    f"evidence[{i}].type: invalid value '{ev_type}'. "
                    f"Must be one of: {', '.join(sorted(VALID_EVIDENCE_TYPES))}"
                )
            # Correction 6: Require reference to be a non-empty string
            reference = ev.get("reference")
            if not isinstance(reference, str) or reference.strip() == "":
                errors.append(f"evidence[{i}]: missing or null field 'reference'")
            # Correction 6: Require description to be a non-empty string
            description = ev.get("description")
            if not isinstance(description, str) or description.strip() == "":
                errors.append(f"evidence[{i}]: missing or null field 'description'")

    # Validate root_cause (Correction 2: enforce correct data type)
    root_cause = report.get("root_cause")
    if not isinstance(root_cause, str) or root_cause.strip() == "":
        errors.append("Missing or empty required field: root_cause")

    # Validate impact (Correction 2: enforce correct data type)
    impact = report.get("impact")
    if not isinstance(impact, str) or impact.strip() == "":
        errors.append("Missing or empty required field: impact")

    # Validate remediation (Correction 2: enforce correct data type)
    remediation = report.get("remediation")
    if not isinstance(remediation, str) or remediation.strip() == "":
        errors.append("Missing or empty required field: remediation")

    # Validate verification_results (Correction 7: require correct array/list type)
    verification_results = report.get("verification_results")
    if verification_results is None:
        verification_results = []
    elif not isinstance(verification_results, list):
        errors.append(f"verification_results: expected list, got {type(verification_results).__name__}")
        verification_results = []

    for i, vr in enumerate(verification_results):
        if not isinstance(vr, dict):
            errors.append(f"verification_results[{i}]: expected dict, got {type(vr).__name__}")
            continue
        # Correction 8: Require method to be a non-empty string
        vr_method = vr.get("method")
        if not isinstance(vr_method, str) or vr_method.strip() == "":
            errors.append(f"verification_results[{i}]: missing or null 'method'")
        else:
            vm = vr_method
            # Validate method is not empty after strip
            if vm.strip() == "":
                errors.append(f"verification_results[{i}].method: empty string")
        # Correction 8: Require result to be one of pass/fail/inconclusive
        if "result" not in vr:
            errors.append(f"verification_results[{i}]: missing 'result'")
        elif vr["result"] is None:
            errors.append(f"verification_results[{i}]: missing or null 'result'")
        elif not isinstance(vr["result"], str):
            errors.append(f"verification_results[{i}].result: expected string, got {type(vr['result']).__name__}")
        elif vr["result"] not in ("pass", "fail", "inconclusive"):
            errors.append(f"verification_results[{i}].result: invalid value '{vr['result']}', must be pass/fail/inconclusive")

    # Check: remediation claims without verification evidence
    has_remediation = remediation and remediation.strip() != ""
    has_verification_results = bool(verification_results)
    if has_remediation and not has_verification_results:
        # A finding marked "Fixed" MUST have verification evidence
        if status == "Fixed":
            errors.append(
                "Finding status is 'Fixed' but no verification_results provided; "
                "verified remediation requires verification evidence"
            )
        else:
            # For other statuses, warn but don't fail
            warnings.append(
                "Remediation provided but no verification_results; "
                "verification claim cannot be confirmed without evidence"
            )

    # Correction 3: Enforce additionalProperties: false
    # Root level: report has additionalProperties: False in schema
    # We validate by checking all required fields are present and checking for
    # known properties. Extra unknown fields are allowed at root level to preserve
    # existing behavior, but nested objects follow schema constraints.

    # Check nested objects for additionalProperties where schema specifies it:
    # - affected_files items: file_path and line_required fields only
    # - evidence items: type, reference, description only
    # - verification_results items: method and result only

    # Validate affected_files nested objects have no unexpected properties
    for i, af in enumerate(affected_files):
        if isinstance(af, dict):
            known_af_keys = {"file_path", "line_range"}
            for key in af:
                if key not in known_af_keys:
                    errors.append(f"affected_files[{i}]: unexpected property '{key}'")

    # Validate evidence nested objects have no unexpected properties
    for i, ev in enumerate(evidence):
        if isinstance(ev, dict):
            known_ev_keys = {"type", "reference", "description"}
            for key in ev:
                if key not in known_ev_keys:
                    errors.append(f"evidence[{i}]: unexpected property '{key}'")

    # Validate verification_results nested objects have no unexpected properties
    for i, vr in enumerate(verification_results):
        if isinstance(vr, dict):
            known_vr_keys = {"method", "result", "details"}
            for key in vr:
                if key not in known_vr_keys:
                    errors.append(f"verification_results[{i}]: unexpected property '{key}'")

    # Check: Critical severity must have recommendation = "block" (hard enforcement)
    sev = report.get("severity")
    recommendation = report.get("recommendation")
    if sev == "Critical":
        if recommendation not in VALID_RECOMMENDATIONS:
            errors.append(
                "Critical severity finding requires recommendation in "
                f"{', '.join(sorted(VALID_RECOMMENDATIONS))}"
            )
        elif recommendation != "block":
            errors.append(
                "Critical severity findings must have recommendation='block' "
                "to prevent release; 'allow' is not permitted"
            )

    valid = len(errors) == 0
    return {
        "valid": valid,
        "errors": errors,
        "warnings": warnings,
    }


def validate_report_file(report_path: str) -> Dict[str, Any]:
    """
    Load a report from a JSON file and validate it.

    Returns the same dict as validate_report().
    """
    try:
        with open(report_path, "r", encoding="utf-8") as f:
            report = json.load(f)
    except json.JSONDecodeError as e:
        return {
            "valid": False,
            "errors": [f"Invalid JSON: {e}"],
            "warnings": [],
        }
    except FileNotFoundError:
        return {
            "valid": False,
            "errors": [f"File not found: {report_path}"],
            "warnings": [],
        }
    except Exception as e:
        return {
            "valid": False,
            "errors": [f"Error reading file: {e}"],
            "warnings": [],
        }

    return validate_report(report)


def main(report_json: str | None = None) -> int:
    """
    Main entry point for command-line validation.

    Usage: python -m sentinel.validator <report_json_string>
    Or:    python -m sentinel.validator <report_file_path>

    Exits with 0 if valid, 1 if invalid.
    """
    args = sys.argv[1:] if report_json is None else []

    if not args and report_json is None:
        print("Usage: python -m sentinel.validator <report_json> | <report_file>")
        print("  Validate a Sentinel security report.")
        return 1

    # Try to parse as JSON first, or use provided report_json arg
    if report_json is not None:
        report_arg = report_json
    else:
        report_arg = args[0] if args else None

    if report_arg is None:
        print("Usage: python -m sentinel.validator <report_json> | <report_file>")
        return 1

    # Try to parse as JSON first
    try:
        report = json.loads(report_arg)
        result = validate_report(report)
    except json.JSONDecodeError:
        # Treat as file path
        result = validate_report_file(report_arg)

    # Output results
    print(f"Report validation {'PASSED' if result['valid'] else 'FAILED'}")
    print()

    if result["errors"]:
        print("ERRORS:")
        for error in result["errors"]:
            print(f"  - {error}")

    if result["warnings"]:
        print("WARNINGS:")
        for warning in result["warnings"]:
            print(f"  - {warning}")

    print()
    if result["valid"]:
        print("The report passes Sentinel validation.")
    else:
        print("The report does NOT pass Sentinel validation.")

    return 0 if result["valid"] else 1