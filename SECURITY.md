# Security Policy

## Supported versions

Version 1.x receives security fixes.

## Reporting a vulnerability

Please use GitHub's private security advisory form on the repository. Do not open a public issue for an undisclosed vulnerability.

Include the affected version, a minimal reproduction, the expected behavior and the observed behavior. Reports are acknowledged within seven days. Fixes are released as patch versions with a changelog entry.

## Scope

In scope:

- Header name or value validation bypasses (CRLF, NUL, control characters)
- CSP source token injection or unsafe keyword acceptance
- CORS origin matching bypasses, including `null`, wildcard plus credentials, prefix and substring tricks
- Cookie prefix invariant bypasses and `SameSite=None` without `Secure`
- WSGI or ASGI middleware header duplication, clobbering or `Vary` loss

Out of scope:

- Vulnerabilities in the applications using this library
- Social engineering or physical access
- Denial of service via extremely large inputs where documented length limits apply

## Design notes

This library is defensive only. It never executes response headers, cookies or policies. All inputs are validated synchronously before emission. No network calls, filesystem access or browser interaction occur at runtime.
