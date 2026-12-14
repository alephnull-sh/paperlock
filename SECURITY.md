# Security Policy

Report security issues privately via [GitHub Security Advisories](https://github.com/alephnull-sh/paperlock/security/advisories/new). Please do not open a public issue.

What counts as a security bug in `paperlock`:

- Any collector path that makes a mutating API call or exchanges workload OIDC tokens (standard local SDK auth handshakes to obtain read-only bearer tokens are expected).
- False negatives in the AWS IAM, Entra FFIC, GCP CEL, or GitHub evaluators that mark an exposed role `verified` (`exit 0`).
- Treating missing permissions (`401`/`403`, omitted `bypass_actors`, Terraform `after_unknown` attributes, or unsupported policy syntax) as `verified` instead of `unverified` (`exit 2`).
- Unbounded memory or CPU growth when parsing untrusted Terraform plans or policy expressions.
- Output files or bundles written with permissions wider than `0600` on POSIX systems.
