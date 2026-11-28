# `paperlock`

`paperlock` checks whether the GitHub governance behind your AWS, Azure, and GCP OIDC trust policies actually holds.

Replacing long-lived cloud keys with OIDC did not eliminate credential risk — it moved the authorization boundary out of cloud IAM and into GitHub repository, ruleset, custom property, and environment settings. Cloud scanners inspect IAM in isolation; CI scanners inspect GitHub in isolation. Both can pass while a single compromised contributor account — or an external fork — can mint production cloud credentials without review.

## What `paperlock` Evaluates

`paperlock` compiles cloud OIDC trust policies across **AWS IAM**, **Microsoft Entra ID + Azure ARM** (both classic exact-match and Flexible Federated Identity Credentials via Graph `/beta` and ARM `2025-01-31-preview`), and **Google Cloud Workload Identity Federation** (official CEL evaluation intersected with `principal://` and `principalSet://` IAM bindings), and resolves them against GitHub's control plane:

- **Paper Locks (`paper-lock` — default CI gate fail):** Cloud policy attempts to enforce a boundary (`environment:prod`, `ref:refs/heads/main`, `refs/tags/v*`, `job_workflow_ref`, or an OIDC custom property), and GitHub silently defeats it — `0` required reviewers, `prevent_self_review: false`, unrestricted `deployment_branch_policy`, unprotected branch/tag, self-editable org custom property (`org_and_repo_actors`), July 15, 2026 immutable `sub` format mismatch (`repo:OWNER@ID/REPO@ID:...`), or a deleted/unclaimed repository.
- **Foreign / Rogue Trusts (`foreign-trust` — default CI gate fail):** Federated credentials or trust statements pointing to GitHub organizations outside `--expected-org` (catches OIDC persistence backdoors).
- **Broad Trusts (`broad-trust` — contextual):** Intentionally wide dev/PR roles (`refs/heads/*`, `pull_request`, `repo:org/*`) reported transparently with their weakest attacker tier without drowning teams in false positives, escalating automatically when `internet-reachable` (e.g. public repo + `pull_request_target` with `id-token: write`) or paired with mutating/admin privilege hints.
- **Hard Evidence Boundary (`unverified`):** Missing GitHub API visibility (`401`/`403`) or unsupported policy expressions resolve to `unverified` (`exit 2`), never `verified`.

## Usage

### 1. Preflight Capability Check

```sh
paperlock check --aws --azure --azure-subscription <sub-id> --gcp-project <proj-id> --org acme
```

### 2. Single-Command Live Multi-Cloud Scan

```sh
export GITHUB_TOKEN="ghp_..."
paperlock scan --aws --azure --gcp-project prod-42 --expected-org acme
```

### 3. Pre-Apply Terraform Plan / Policy PR Gate (`--candidate`)

Gate proposed IAM trust changes before `terraform apply` (supports `aws_iam_role`, `azuread_*`, `azurerm_*`, `azapi_resource` FFICs, and `google_iam_workload_identity_pool_provider` × IAM bindings, as well as raw policy JSON files or directories):

```sh
terraform plan -out=tfplan.binary
terraform show -json tfplan.binary > tfplan.json

# Gate against live GitHub governance (or --github-bundle):
paperlock scan --candidate tfplan.json --expected-org acme
```

### 4. Decoupled Zero-Shared-Credential Scan (Separate Cloud & GitHub Teams)

```sh
# Cloud IAM team exports OIDC trusts (0600 bundle):
paperlock collect cloud --aws --azure --azure-subscription <sub-id> -o cloud-bundle.json

# GitHub Admin / AppSec team exports only referenced repo governance:
paperlock collect github --from-cloud-bundle cloud-bundle.json -o github-bundle.json

# Offline cross-plane verification:
paperlock scan --cloud-bundle cloud-bundle.json --github-bundle github-bundle.json --expected-org acme
```

### 4. Local Sample Demo

```sh
make build
./bin/paperlock scan \
  --cloud-bundle testdata/cloud-bundle.json \
  --github-bundle testdata/github-bundle.json \
  --expected-org acme
```

## License

Apache License 2.0 — see [LICENSE](LICENSE).
