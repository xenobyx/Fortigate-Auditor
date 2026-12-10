# FortiGate CIS Security Audit Tool

A Python-based security auditing tool for analysing FortiGate firewall configuration exports against the CIS FortiGate 7.4.x Benchmark and additional security best practices.

The tool is designed to identify security misconfigurations, assess firewall policies, and generate detailed findings suitable for penetration testing reports and Dradis integration.

## Features

- CIS FortiGate 7.4.x security configuration assessments
- Support for multiple FortiGate configuration files
- Administrative access security checks
- SSL VPN and IPsec VPN configuration checks
- Firewall policy analysis
- Network segregation checks
- Detection of disabled and potentially contradictory firewall rules
- Logging and monitoring configuration checks
- Cryptographic security assessments
- Configuration evidence with line numbers
- Finding descriptions and remediation recommendations
- CVSS v3 scoring
- Combined reporting across multiple firewalls
- Dradis-compatible CSV reporting
- Manual verification identification

> **Note:** These are the intended audit capabilities. The exact checks implemented depend on the script version. Not every CIS recommendation is necessarily fully automated.

---

## Requirements

- Python 3.9 or later, subject to dependency compatibility
- macOS or Linux
- Exported FortiGate configuration files
- Required Python dependencies

### Installation

Clone or download the project:

```bash
git clone <repository-url>
cd <repository-directory>
```

Create a Python virtual environment:

```bash
python3 -m venv venv
source venv/bin/activate
```

Install the required dependencies:

```bash
pip install reportlab==4.2.5
```

ReportLab is only required if your version of the script generates PDF reports.

---

## Configuration Files

Export the configuration from each FortiGate firewall.

Example directory structure:

```text
FortiGate-Audit/
│
├── fortigate_auditor.py
│
├── configs/
│   ├── FW01.conf
│   ├── FW02.conf
│   ├── FW03.conf
│   └── FW04.conf
│
├── reports/
│
└── README.md
```

The tool is intended to process multiple firewall configurations and generate individual and combined reports.

Configuration files should be treated as sensitive because they may contain internal network information, authentication settings and other security-related data.

---

## Usage

First, check the available command-line arguments:

```bash
python3 fortigate_auditor.py --help
```

For the previously discussed `fortigate_auditor.py` interface:

```bash
python3 fortigate_auditor.py ./configs -o ./reports
```

For the alternative `fortigate_audit.py` interface:

```bash
python3 fortigate_audit.py ./configs --output-dir ./reports
```

Use the command matching your installed script.

### Example

```bash
python3 fortigate_auditor.py ./configs -o ./reports
```

The intended workflow is to:

1. Read the configuration files.
2. Identify firewall hostnames.
3. Analyse supported security settings.
4. Compare configurations against implemented checks.
5. Identify security findings.
6. Collect configuration evidence.
7. Generate individual reports.
8. Generate combined reports.

---

## Security Checks

The audit project covers several security assessment categories.

### 1. Administrative Security

Checks may include:

- Administrative access restrictions
- Administrative inactivity timeout
- Management interface exposure
- Administrative authentication settings
- Trusted host configuration
- Management protocols

**Project-specific requirement:**

Administrative inactivity timeout must not exceed five minutes.

Example:

```text
config system global
    set admintimeout 5
end
```

### 2. SSL VPN Security

Checks may include:

- SSL VPN configuration
- SSL VPN TLS settings
- SSL VPN certificates
- SSL VPN authentication configuration
- SSL VPN inactivity timeout
- VPN access restrictions

**Project-specific requirement:**

SSL VPN user inactivity timeout must not exceed five minutes.

SSL VPN authentication timeout, login timeout and user inactivity timeout must be assessed separately.

### 3. Firewall Policy Security

Checks may include:

- Overly permissive firewall policies
- Any-to-any rules
- Unrestricted services
- Insecure administrative services
- Disabled firewall policies
- Potentially contradictory rules
- Overlapping policies
- Redundant rules
- Network segregation issues

Some checks require manual verification because configuration exports do not always provide sufficient information to determine effective network access.

### 4. Cryptographic Security

Checks may include:

- TLS configuration
- SSL VPN encryption settings
- Weak cryptographic algorithms
- Certificate configuration
- IPsec VPN cryptographic settings

### 5. Logging and Monitoring

Checks may include:

- Security logging configuration
- Administrative activity logging
- Traffic logging
- Remote logging
- SNMP configuration
- Monitoring settings

### 6. Additional Security Controls

Other assessment areas may include:

- DNS configuration
- NTP configuration
- Security profiles
- Denial-of-service protection
- Local-in policies
- System hardening

**Important:** The categories above describe the project's intended coverage. Verify individual check IDs against the actual script before claiming a check is implemented.

---

## Reporting

The project has been designed to generate multiple reporting formats.

### HTML Report

Provides human-readable security findings, including:

- Firewall hostname
- Finding title
- Severity
- Description
- Configuration evidence
- Configuration line number
- Remediation recommendations
- Manual verification requirements

### CSV Report

Provides structured findings suitable for:

- Microsoft Excel
- Security assessment tracking
- Finding review
- Dradis integration

### JSON Report

Provides machine-readable results for:

- Automation
- Custom reporting
- Data processing
- Integration with other security tools

### Text Report

Provides a simplified, readable representation of the assessment results.

### PDF Report

Some versions of the script may also generate PDF reports.

PDF generation depends on the installed script version and its dependencies.

---

## Combined Reporting

The tool is intended to consolidate findings across multiple FortiGate firewalls.

Previously discussed combined reports include:

```text
combined_findings.csv
combined_findings_detail.csv
```

Combined reporting allows security findings from multiple firewalls to be reviewed together.

The exact generated filenames depend on the script version.

---

## Combined Detailed Findings CSV

The requested reporting structure includes the following fields:

| Column | Description |
|--------|-------------|
| ID | Unique finding identifier |
| Hostname | Affected firewall |
| Source File | Source configuration file |
| Check ID | Security check identifier |
| Severity | Finding severity |
| Category | Security assessment category |
| Title | Finding title |
| Description | Professional finding description |
| Remediation | Recommended corrective action |
| CIS Reference | Applicable CIS benchmark reference |
| Evidence | Configuration evidence and line number |
| CVSS3 | Numeric CVSS v3 score |

### Evidence Example

```text
Line 145: set admintimeout 100
```

Evidence should:

- Reference the actual configuration setting.
- Include the relevant line number.
- Avoid unnecessary filesystem paths.
- Support the reported finding.
- Be suitable for security assessment reporting.

Where appropriate, structured JSON evidence may be used as a fallback.

However, JSON fallback evidence should not be treated as proof of a specific configuration line unless it contains supporting data.

---

## CVSS Scoring

The reporting design includes CVSS v3 scoring.

Scores may be calculated using assigned CVSS vectors based on the security issue.

Example:

```text
CVSS3: 7.5
```

CVSS scores should be reviewed before inclusion in a final client report.

Automatically estimated scores should not be treated as independently validated assessments.

---

## Manual Verification

Not all security checks can be conclusively performed using configuration exports.

Some findings require additional verification.

Examples include:

- Effective network segregation
- Firewall rule reachability
- External authentication enforcement
- SSL VPN MFA enforcement
- Identity-provider security policies
- Certain logging and monitoring controls
- Controls requiring runtime information

### Finding Classification

Results should distinguish between:

| Status | Description |
|--------|-------------|
| Confirmed Finding | Configuration evidence supports a security issue |
| Pass | Available evidence supports compliance |
| Manual Review | Additional verification is required |
| Not Applicable | The control does not apply |
| Not Assessed | The check was not performed or is unsupported |

### Important

The absence of a finding does not necessarily indicate that a security control passed.

It may mean:

- The check was not implemented.
- The configuration was not recognised.
- The feature was disabled or not applicable.
- Additional evidence is required.
- The check requires manual verification.

Manual-review items should not be imported into Dradis as confirmed vulnerabilities without supporting evidence.

---

## SSL VPN MFA Verification

Where SSL VPN authentication uses SAML, RADIUS or another external identity provider, MFA may be enforced outside the FortiGate.

For example:

- Microsoft Entra ID
- FortiAuthenticator
- External RADIUS authentication services

The absence of local FortiGate two-factor authentication settings does not necessarily indicate that MFA is disabled.

Auditors should verify:

1. Whether SSL VPN is enabled.
2. Which authentication methods are permitted.
3. Which users and groups can connect.
4. Whether MFA is enforced for each authentication path.
5. Whether MFA bypasses or exclusions exist.

External identity-provider policies and authentication logs may be required.

---

## Dradis Integration

The combined detailed findings CSV is intended to support importing security findings into Dradis.

Before importing:

1. Review finding titles and descriptions.
2. Verify configuration evidence.
3. Confirm affected firewall hostnames.
4. Validate severity ratings.
5. Review CVSS scores.
6. Confirm remediation recommendations.
7. Remove unsupported findings.
8. Separate manual-review items from confirmed vulnerabilities.

### Recommended Finding Structure

Each finding should include:

**Title**

A concise description of the security issue.

**Description**

An explanation of the identified weakness and associated security risk.

**Evidence**

The relevant configuration setting and line number.

**Remediation**

A clear recommendation describing how the issue can be resolved.

Where appropriate, include FortiOS CLI remediation commands.

**Severity**

An appropriate severity rating supported by the identified risk.

**CVSS3**

A numerical CVSS v3 score, where applicable.

---

## Troubleshooting

### Missing Python Dependencies

Check the Python version:

```bash
python3 --version
```

Check installed dependencies:

```bash
python3 -m pip list
```

If the installed script requires ReportLab:

```bash
python3 -m pip install reportlab==4.2.5
```

### No Findings Generated

If a firewall produces no findings:

1. Verify that the configuration file was processed.
2. Confirm the configuration format is supported.
3. Check whether the relevant security checks are implemented.
4. Review any processing errors.
5. Perform manual verification where necessary.

Do not assume that a firewall is compliant simply because no findings were generated.

### Missing Configuration Evidence

If a finding does not contain sufficient evidence:

1. Review the original configuration.
2. Identify the relevant configuration block.
3. Confirm the affected setting.
4. Capture the correct line number.
5. Verify that the evidence supports the finding.

---

## Recommended Assessment Workflow

1. Export FortiGate firewall configurations.
2. Back up the current audit script and existing reports.
3. Confirm the FortiOS version.
4. Confirm the applicable CIS benchmark version.
5. Execute the audit script.
6. Review individual firewall reports.
7. Review combined findings.
8. Verify configuration evidence.
9. Complete manual security checks.
10. Validate severity and CVSS ratings.
11. Import confirmed findings into Dradis.
12. Produce the final security assessment report.

---

## Supported Environment

The project has been developed around the following assessment environment:

| Component | Details |
|-----------|---------|
| Firewall Platform | Fortinet FortiGate |
| FortiOS Version | 7.4.5 |
| Number of Firewalls | 4 |
| Benchmark | CIS FortiGate 7.4.x |
| Previously Supplied Benchmark | v1.0.1 |
| Programming Language | Python |
| Operating System | macOS / Linux |
| Reporting | HTML, CSV, JSON, Text |
| Additional Reporting | PDF where implemented |
| Findings Management | Dradis |

---

## Limitations

This tool is intended to assist security professionals with FortiGate configuration assessments.

It does not replace:

- Manual penetration testing
- Live firewall verification
- Network connectivity testing
- Firewall policy validation
- Identity-provider security reviews
- Professional security assessment judgement

Not all CIS benchmark recommendations can necessarily be validated automatically.

Automated findings should be reviewed before inclusion in a final security assessment report.

---

## Disclaimer

This project is intended for authorised security assessments and configuration reviews.

Users are responsible for validating findings, confirming benchmark applicability and ensuring that remediation recommendations are appropriate for the assessed environment.
