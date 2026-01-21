# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :--- |
| 1.x | Yes |

## Reporting a Vulnerability

We take security vulnerabilities seriously. If you discover a security issue, please report it responsibly.

### How to Report

**Do NOT open a public GitHub issue for security vulnerabilities.**

Instead, please send an email to the project maintainer with:

1. A description of the vulnerability.
2. Steps to reproduce the issue.
3. Potential impact assessment.
4. Any suggested fixes (optional).

### What to Expect

- **Acknowledgment**: We will acknowledge receipt of your report within 48 hours.
- **Investigation**: We will investigate the issue and determine its severity.
- **Fix Timeline**: Critical issues will be addressed within 7 days. Non-critical issues may take longer.
- **Disclosure**: Once a fix is released, we will publicly acknowledge your contribution (unless you prefer to remain anonymous).

## Security Measures in This Project

This project implements several security measures:

1. **SSRF Protection**: All URLs are validated to prevent Server-Side Request Forgery.
2. **Input Validation**: URL length and format are strictly validated.
3. **ML-Based Phishing Detection**: A hybrid model scores URLs for malicious intent.
4. **No Sensitive Data Storage**: The system does not store user data or URLs beyond logging.

## Scope

The following are in scope for security reports:

- Vulnerabilities in `lambda_function.py` (backend logic).
- SSRF bypass techniques.
- ML model evasion that could allow phishing URLs.
- XSS or injection vulnerabilities in frontend HTML.

The following are out of scope:

- Denial of Service attacks (rate limiting is handled at the infrastructure level).
- Social engineering attacks on maintainers.
- Issues in third-party dependencies (report those to the respective projects).

Thank you for helping keep this project secure.
