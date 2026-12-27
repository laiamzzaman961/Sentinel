# Sentinel v0.1.0 — Current Security Capabilities

## Overview

Sentinel is an independent security audit report validation framework for AI coding agents.

Version 0.1.0 focuses on validating security audit reports rather than independently detecting vulnerabilities.

AI coding agents perform the security analysis. Sentinel validates the resulting reports against defined structural, evidentiary, and policy requirements.

## 1. Security Audit Instructions

Sentinel currently includes a Claude Code project skill:

`.claude/skills/sentinel-security-audit/SKILL.md`

The skill provides general-purpose instructions for AI-assisted security auditing.

It guides compatible agents to:

- Inspect relevant source code and tests.
- Identify potential vulnerabilities.
- Locate concrete evidence.
- Explain vulnerability root causes and impacts.
- Distinguish confirmed vulnerabilities from suspected issues.
- Recommend appropriate remediation.
- Define verification procedures.
- Produce structured security audit reports.

The skill does not contain dedicated vulnerability detection engines.

## 2. Security Report Validation

Sentinel Core provides independent validation of security audit reports.

The Python validator enforces:

| Validation Area | Description |
|---|---|
| Required fields | Checks required report and finding fields. |
| Severity values | Restricts findings to defined severity levels. |
| Finding statuses | Enforces accepted finding status values. |
| Evidence requirements | Checks evidence types, references, and descriptions. |
| Affected files | Validates affected-file line ranges. |
| Remediation verification | Requires verification records for remediation claims. |
| Critical release gate | Requires Critical findings to use a blocking release recommendation. |

### Supported Severity Values

- Critical
- High
- Medium
- Low
- Informational

### Supported Finding Statuses

- Confirmed
- Needs validation
- Rejected
- Fixed
- Accepted risk

## 3. Supported Evidence Types

Sentinel recognizes six evidence types:

| Evidence Type | Purpose |
|---|---|
| Code | Source-code references supporting a finding. |
| Test | Test-related evidence. |
| Log | Relevant application or system logs. |
| Configuration | Configuration-related evidence. |
| Output | Command or execution output. |
| Screenshot | Visual evidence. |

These are accepted evidence categories. Sentinel validates report requirements; it does not independently authenticate evidence or guarantee that evidence proves a vulnerability.

## 4. Current Security Coverage

Sentinel v0.1.0 provides general-purpose AI-assisted security auditing instructions and report validation.

It does not currently provide dedicated detection engines for individual vulnerability classes.

The following areas are potential future development targets, not existing v0.1.0 detection capabilities:

- Application Security
- Authentication and Authorization
- API Security
- Cryptography and Secrets Management
- Infrastructure Security
- Dependency and Supply Chain Security
- AI Application Security
- Cloud and Container Security

## 5. Current Integrations

**Available:**

- Standalone Python report validator.
- Claude Code project skill.

**Planned:**

- Google Antigravity.
- OpenCode.
- Cursor.
- Other compatible AI coding environments.

Integrations will be documented and tested individually before being advertised as supported.

## 6. Technical Implementation

Sentinel Core uses Python's standard library and has no third-party runtime dependencies.

The JSON Schema in `sentinel/report_schema.py` defines the expected report structure and serves as a structural reference.

The Python implementation in `sentinel/validator.py` performs runtime validation independently. It does not execute or validate against the JSON Schema file.

Run the validator:

```bash
python -m sentinel.validator path/to/report.json
```

Exit codes:

- `0` — Report passes validation.
- `1` — Report fails validation.

## 7. Current Limitations

Sentinel v0.1.0:

- Does not independently scan source code for vulnerabilities.
- Does not execute penetration tests.
- Does not guarantee that reported vulnerabilities are genuine.
- Does not authenticate the origin or integrity of submitted evidence.
- Does not independently perform static or dynamic application security testing.
- Does not provide dedicated vulnerability detection engines.

## 8. Future Development

Potential improvements include:

- Specialized security audit modules.
- Additional AI coding environment integrations.
- External security scanner integrations.
- A documented architecture for community-developed modules.
- Benchmarking of audit quality, evidence accuracy, and validation reliability.

Future development will prioritize keeping Sentinel Core lightweight and independent.

---

**Version:** 0.1.0  
**Project:** Sentinel  
**Purpose:** Security audit report validation for AI coding agents
