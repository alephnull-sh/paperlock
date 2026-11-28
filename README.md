# `paperlock`

`paperlock` checks whether the GitHub governance behind your AWS, Azure, and GCP OIDC trust policies actually holds.

Replacing long-lived cloud keys with OIDC did not eliminate credential risk — it moved the authorization boundary out of cloud IAM and into GitHub repository, ruleset, custom property, and environment settings. Cloud scanners inspect IAM in isolation; CI scanners inspect GitHub in isolation. Both can pass while a single compromised contributor account — or an external fork — can mint production cloud credentials without review.

## What `paperlock` Evaluates

`paperlock` compiles cloud OIDC trust policies across **AWS IAM**, **Microsoft Entra ID + Azure ARM** (both classic exact-match and Flexible Federated Identity Credentials), and **Google Cloud Workload Identity Federation** (official CEL evaluation intersected with `principal://` and `principalSet://` IAM bindings), and resolves them against GitHub's control plane:

- **Paper Locks (`paper-lock` — default CI gate fail):** Cloud policy attempts to enforce a boundary (`environment:prod`, `ref:refs/heads/main`, `refs/tags/v*`, `job_workflow_ref`, or an OIDC custom property), and GitHub silently defeats it — `0` required reviewers, `prevent_self_review: false`, unrestricted `deployment_branch_policy`, unprotected branch/tag, self-editable org custom property (`org_and_repo_actors`), July 15, 2026 immutable `sub` format mismatch (`repo:OWNER@ID/REPO@ID:...`), or a deleted/unclaimed repository.
- **Foreign / Rogue Trusts (`foreign-trust` — default CI gate fail):** Federated credentials or trust statements pointing to GitHub organizations outside `--expected-org` (catches OIDC persistence backdoors).
- **Broad Trusts (`broad-trust` — contextual):** Intentionally wide dev/PR roles (`refs/heads/*`, `pull_request`, `repo:org/*`) reported transparently with their weakest attacker tier without drowning teams in false positives, escalating automatically when `internet-reachable` (e.g. public repo + `pull_request_target` with `id-token: write`) or paired with mutating/admin privilege hints.
- **Hard Evidence Boundary (`unverified`):** Missing GitHub API visibility (`401`/`403`) or unsupported policy expressions resolve to `unverified` (`exit 2`), never `verified`.

## Quick Demo (Decoupled Bundle Scan)

```sh
make build
./bin/paperlock scan \
  --cloud-bundle testdata/cloud-bundle.json \
  --github-bundle testdata/github-bundle.json \
  --expected-org acme
```

## Architecture

- `cmd/paperlock` & `internal/cli` — Cobra CLI surface
- `internal/domain` — Strongly typed cross-plane models, generic `Evidence[T]` wrappers, and versioned bundle/report schemas
- `internal/oidc/github` — GitHub Actions JWT claim synthesizer (legacy, July 15, 2026 immutable `OWNER@ID/REPO@ID` subjects, custom `include_claim_keys`, April 2026 Repository Custom Properties, and targeted workflow YAML OIDC inspection)
- `internal/policy/{aws,azure,gcp}` — Spec-faithful trust compilers for AWS IAM (`ForAllValues` vacuous truth, `StringLike`, `Allow`/`Deny`), Entra FFIC (`claimsMatchingExpression` lexer & AST), and GCP WIF (`cel.dev/cel-go` + `ext.Strings()` with evaluation cost bounds)
- `internal/resolver` — Cross-plane attacker-persona synthesizer (`internet-reachable`, `any-org-repo`, `single-writer-unreviewed`, `reviewed-gate`) producing concrete token witnesses

## License

Apache License 2.0 — see [LICENSE](LICENSE).
