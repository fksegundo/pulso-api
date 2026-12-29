# Security Policy

## Supported Versions

| Version | Supported |
| ------- | --------- |
| latest (`0.x`) | :white_check_mark: |
| older releases | :x: |

## Reporting a Vulnerability

If you discover a security vulnerability in Pulso API (including authentication, OAuth2, scoped API keys, or webhook handling):

1. **Do not** open a public GitHub Issue for sensitive vulnerabilities.
2. Use GitHub's **Private Vulnerability Reporting** (Security Advisories) in this repository, or contact the maintainer directly via GitHub.
3. Include a clear description of the issue, steps to reproduce, and potential impact.

## Security Considerations

- Always run Pulso API behind HTTPS/TLS in production and protect OAuth2 secrets and API keys.
- Official release binaries and Docker images are built transparently by GitHub Actions.
