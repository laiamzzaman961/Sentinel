# Sentinel

**An independent security audit report validation framework for AI coding agents.**

Sentinel provides a standardized validation layer for AI-assisted security audits. It enforces report structure, evidence requirements, remediation verification, and security reporting policies.

AI agents perform the security analysis. Sentinel validates the reports they produce.

---

## Why Sentinel?

AI coding agents can inspect source code, identify potential vulnerabilities, and generate security audit reports. However, those reports can contain unsupported claims, incomplete evidence, inconsistent findings, or incorrect release recommendations.

Sentinel addresses the reporting and validation side of this problem.

It provides an independent framework for checking whether security audit reports meet defined structural, evidentiary, and policy requirements.

**Sentinel does not replace security analysis. It makes security reporting more structured, consistent, and verifiable.**

## Architecture

Sentinel separates security analysis from report validation.

### 1. Sentinel Core

The core consists of three main components:

**Report Schema** (`sentinel/report_schema.py`)

Defines the expected structure of security audit reports, including required fields, severity and status values, affected-file line ranges, evidence requirements, and verification records.

**Report Validator** (`sentinel/validator.py`)

Standard-library Python implementation that validates reports at runtime, enforcing:

- Required fields.
- Allowed severity values: Critical, High, Medium, Low, Informational.
- Allowed finding statuses: Confirmed, Needs validation, Rejected, Fixed, Accepted risk.
- Evidence requirements.
- Affected-file line ranges.
- Verification records for remediation claims.
- Critical severity release-blocking requirements.

**Test Suite** (`sentinel/tests/`)

Automated unit tests using Python's standard `unittest` framework.

### 2. Sentinel Security Audit Skill

Sentinel currently includes a Claude Code project skill:

`.claude/skills/sentinel-security-audit/SKILL.md`

It instructs compatible AI agents to:

- Inspect relevant source code and tests.
- Identify potential vulnerabilities.
- Locate concrete evidence.
- Explain root causes and impacts.
- Distinguish confirmed vulnerabilities from suspected issues.
- Recommend remediation.
- Define verification procedures.
- Produce structured security reports.

The skill provides general-purpose auditing instructions. It does not implement dedicated vulnerability detection engines.

## Current Capabilities — v0.1.0

| Capability | Availability |
|---|---|
| Security audit report schema | Available |
| Python report validator | Available |
| Evidence requirements | Available |
| Remediation verification requirements | Available |
| Critical finding release gate | Available |
| Claude Code security audit skill | Available |
| Universal IDE integrations | Planned |
| Specialized security audit modules | Planned |
| External scanner integrations | Planned |

### Supported Evidence Types

Sentinel recognizes six evidence types:

- Code
- Test
- Log
- Configuration
- Output
- Screenshot

For a detailed breakdown, see [Current Security Capabilities](docs/security-coverage/current-capabilities.md).

## Installation

Clone the repository:

```bash
git clone https://github.com/laiamzzaman961/Sentinel.git
cd Sentinel
```

Sentinel Core currently uses Python's standard library and requires no third-party runtime dependencies.

## Usage

Validate a security audit report:

```bash
python -m sentinel.validator path/to/report.json
```

### Exit Codes

- `0` — Report passes validation.
- `1` — Report fails validation.

### Important Implementation Detail

The JSON Schema in `sentinel/report_schema.py` serves as a structural reference defining report fields, enums, and constraints.

The standard-library Python validator in `sentinel/validator.py` performs runtime validation at the Python level. It does not execute or validate against the JSON Schema file.

## Running Tests

Run the automated test suite:

```bash
python -m unittest discover -s sentinel/tests -v
```

## Supported Environments

Sentinel is being developed as an independent framework rather than a tool tied to a single AI coding environment.

**Currently available:**

- Standalone Python report validator.
- Claude Code project skill.

**Planned integrations:**

- Google Antigravity.
- OpenCode.
- Cursor.
- Other compatible AI coding environments.

Each integration will be documented and tested individually before being advertised as supported.

## Security Coverage and Future Modules

Sentinel v0.1.0 provides general-purpose AI-assisted security auditing instructions and independent report validation.

It does not guarantee dedicated detection coverage for individual vulnerability classes.

Future development may introduce specialized security modules covering:

- **Application Security:** SQL injection, cross-site scripting, command injection, and path traversal.
- **Authentication and Authorization:** Broken access control, IDOR, session weaknesses, and privilege escalation.
- **API Security:** Broken object-level authorization, excessive data exposure, and insecure endpoints.
- **Cryptography and Secrets:** Weak cryptographic implementations, exposed credentials, and insecure secret management.
- **Infrastructure Security:** Configuration weaknesses, unsafe permissions, and deployment security.
- **Dependency and Supply Chain Security:** Vulnerable dependencies and suspicious package changes.
- **AI Application Security:** Prompt injection, unsafe tool permissions, and sensitive data exposure.
- **Cloud and Container Security:** IAM weaknesses, exposed storage, and container misconfigurations.

These are proposed future development areas, not existing v0.1.0 detection capabilities.

## Roadmap

Sentinel's planned development direction includes:

1. **Documentation:** Installation guides, security coverage documentation, and contribution guidelines.
2. **Universal Integrations:** Support for multiple AI coding environments.
3. **Extensible Security Modules:** A documented architecture for adding specialized audit capabilities.
4. **Benchmarking and Verification:** Systematic evaluation of audit quality, evidence accuracy, and validation reliability.
5. **Distribution:** Improved installation and developer experience.

Future releases will prioritize maintaining a lightweight, independent core.

## Limitations

Sentinel v0.1.0:

- Does not independently scan source code for vulnerabilities.
- Does not execute penetration tests.
- Does not guarantee that reported vulnerabilities are genuine.
- Does not authenticate the origin or integrity of submitted evidence.
- Does not independently perform static or dynamic application security testing.
- Does not provide dedicated detection engines for individual vulnerability classes.

AI coding agents and their available tools perform the actual security analysis. Sentinel validates the resulting reports.

Sentinel is not a production-ready autonomous security platform or vulnerability scanner.

## Contributing

Sentinel is intended to be an extensible open-source project.

Contributions involving documentation, testing, integrations, security audit modules, and improvements to Sentinel Core are welcome.

Detailed contribution guidelines and module development documentation will be added as the project evolves.

## Design Philosophy

Sentinel follows three principles:

1. **Independence:** Report validation should not depend on a particular AI coding agent.
2. **Evidence First:** Security claims and remediation records must satisfy defined evidence requirements.
3. **Lightweight Core:** Sentinel Core should remain independent, portable, and free from third-party runtime dependencies.

The long-term goal is to provide a consistent security report validation framework that developers can use across different AI-assisted development environments.

## License

Sentinel is licensed under the [MIT License](LICENSE).
