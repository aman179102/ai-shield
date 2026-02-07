# Security Policy

AIShield takes security vulnerabilities seriously. If you believe you have found a security issue, we want to hear from you.

## Reporting a vulnerability

Do not open a public GitHub issue for security-sensitive bugs.

Instead, report vulnerabilities privately:

- Email: security@aishield.dev (preferred)
- If email is not available, open a GitHub issue with no sensitive details and request a private contact channel.

Include the following information when possible:

- A clear description of the issue and its impact
- Reproduction steps or proof-of-concept
- Affected versions/commits
- Any mitigations you are aware of

## Responsible disclosure

We follow responsible disclosure practices:

- Please allow us reasonable time to investigate and remediate before public disclosure.
- We may request additional context, logs, or reproduction details.
- If you plan to publish details, coordinate with us first so we can provide a fix and advisory.

## Response expectations

We aim to respond quickly and transparently:

- Initial response: within 3 business days
- Triage and severity assessment: within 7 business days
- Fix timeline: depends on severity and scope

For critical issues that affect common deployments (credential exposure, RCE, auth bypass, data exfiltration), we prioritize immediate mitigation guidance and an expedited patch.

## Scope

In scope:

- Vulnerabilities in the SDK, backend service, and default configurations
- Issues that could lead to data exfiltration, privilege escalation, policy bypass, or secret exposure

Out of scope:

- Vulnerabilities in third-party dependencies that do not affect AIShield usage beyond upstream impact
- Denial-of-service via extreme inputs without realistic operational constraints (unless trivially exploitable)

Thank you for helping keep AIShield and its users secure.
