# Sentinel

A security audit report validation framework for AI coding agents.

## Purpose

Sentinel is an independent framework for validating security audit reports produced by AI coding agents. It does **not** scan code or autonomously detect vulnerabilities. Instead, it provides a standardized way to:

- Validate the structure of security audit reports
- Enforce verifiable evidence requirements
- Verify remediation verification records
- Enforce release recommendations (e.g., Critical findings must block release)

AI coding agents perform the actual security analysis and author reports. Sentinel validates that those reports meet structural, evidentiary, and policy requirements.

## Architecture

### Sentinel Core

The core consists of:

1. **Report Schema** (`sentinel/report_schema.py`) — JSON Schema defining the structure of security audit reports, including required fields, allowed severity/status values, affected file line ranges, evidence requirements, and verification result records.

2. **Report Validator** (`sentinel/validator.py`) — Standard-library Python code that validates reports at runtime, enforcing:
   - Required fields
   - Allowed severity values (Critical, High, Medium, Low, Informational)
   - Allowed finding statuses (Confirmed, Needs validation, Rejected, Fixed, Accepted risk)
   - Evidence requirements (type, reference, description)
   - Affected file line ranges
   - Verification records for remediation claims
   - Critical severity blocking release recommendations

3. **Test Suite** (`sentinel/tests/`) — Unit tests using Python's standard `unittest` framework

### Sentinel Security Audit Skill

A Claude Code project skill (`.claude/skills/sentinel-security-audit/SKILL.md`) that instructs agents to inspect source code and tests, identify potential vulnerabilities, locate concrete evidence, explain root causes and impacts, recommend remediation, define verification procedures, and produce structured security reports.

## Runtime validation

The JSON Schema in `sentinel/report_schema.py` serves as a structural reference defining report fields, enums, and constraints. The standard-library Python validator in `sentinel/validator.py` performs runtime validation at the Python level; it does not execute or validate against the JSON Schema file.

Run:

```bash
python -m sentinel.validator path/to/report.json
```

Exit code 0 = valid, exit code 1 = invalid.

## Current Development Status

**MVP v0.1.0** — Initial release with:

- JSON Schema for security audit reports
- Standard-library Python report validator (no third-party runtime dependencies)
- Unit test suite
- CLI entry point
- Core validation rules for severity, status, evidence, and remediation

## Limitations

- Sentinel validates report **integrity and evidence requirements**, not whether vulnerabilities are genuine
- AI coding agents perform the security analysis; Sentinel only validates their reports
- No databases, background services, or local AI models required
- Lightweight and standalone — designed for modest hardware
- Not a production-ready security platform; do not use as an autonomous vulnerability scanner

## License

MIT. See the LICENSE file for details (to be added when creating the GitHub repository).
