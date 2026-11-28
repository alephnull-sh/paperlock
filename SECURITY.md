# Security Policy

## Reporting a Vulnerability

Please report suspected security vulnerabilities privately through
[GitHub Security Advisories](https://github.com/alephnull-sh/paperlock/security/advisories/new).
Do not open a public issue for a security report.

## Scope

`paperlock` inspects AWS, Azure, GCP, and GitHub control-plane metadata to evaluate OIDC trust boundaries. Issues in scope include:

- Any execution path where a `paperlock` provider adapter performs a mutating API call or mints workload credentials
- Any false-negative bug in AWS IAM, Entra FFIC, GCP CEL, or GitHub governance evaluation that classifies an exposed trust rule as `verified` (`reviewed-gate`)
- Collapsing missing API visibility (`401`/`403` or unsupported expressions) into `verified` instead of `unverified`
- Resource exhaustion or unbounded evaluation cost when parsing untrusted Terraform plans, IAM policies, FFIC expressions, or CEL conditions
- `--redact` output leaking account IDs, role ARNs, app IDs, project IDs, or repository/environment identifiers
- Output artifacts or snapshot bundles created with permissions wider than `0600` on POSIX filesystems
- Undisclosed outbound network connections or telemetry
