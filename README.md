# paperlock

`paperlock` checks whether the GitHub settings behind your AWS, Azure, and GCP OIDC trust policies actually hold up. It is strictly read-only and never exchanges OIDC tokens. Background write-up: [alephnull.sh](https://alephnull.sh).

An AWS role locked with `StringEquals` to `repo:acme/infra:environment:prod` passes every IAM and Terraform scanner. If the `prod` environment in GitHub has zero required reviewers and allows all branches (or does not exist yet, so GitHub Actions creates it unprotected on first run), anyone with write access to `acme/infra` can push a branch and mint production credentials:

```text
$ paperlock scan --aws --expected-org acme

  aws · arn:aws:iam::111122223333:role/prod-terraform-deploy
    [critical] paper-lock (single-writer-unreviewed) · acme/infra (environment:prod)
    Cloud policy trusts environment:prod on acme/infra, but GitHub environment "prod"
    has 0 required reviewers and allows unreviewed branches; any repo writer can push a branch and mint credentials.
    Witness sub: repo:acme/infra:environment:prod
    Fix: Configure >= 1 required reviewer with prevent_self_review=true on environment "prod"
         and restrict deployment_branch_policy to review-protected branches.

Policy: 1 gated finding(s) · exit 1
```

## Install

```sh
go install github.com/alephnull-sh/paperlock/cmd/paperlock@v0.1.0
```

Pre-built static binaries for Linux, macOS, and Windows are on the [Releases](https://github.com/alephnull-sh/paperlock/releases) page. To try it offline against the bundled fixtures:

```sh
paperlock scan --cloud-bundle testdata/cloud-bundle.json --github-bundle testdata/github-bundle.json --expected-org acme
```

## Usage

Print the minimum read-only IAM, Entra/ARM, GCP, and GitHub permissions and verify API access before scanning:

```sh
paperlock setup
paperlock check --aws --gcp-project prod-42 --org acme --repo acme/infra
```

Note on GitHub tokens: use a fine-grained PAT or GitHub App token with `Metadata: Read-only`, `Actions: Read-only`, and `Administration: Read-only` (plus `Contents: Read-only` to check `.github/workflows` on public or reusable-workflow repos). Without `Administration: Read-only`, GitHub silently omits `bypass_actors` from ruleset responses and `paperlock` marks those branches `unverified` (`exit 2`).

Scan live cloud accounts against GitHub:

```sh
export GITHUB_TOKEN="github_pat_..."
paperlock scan --aws --azure-subscription <sub-id> --gcp-project prod-42 --expected-org acme
```

Use `--azure-app-id <id>` to check specific Entra App Registrations instead of `--azure` (full tenant), and `-v` to print passing roles and full witness JWT claims.

Check a Terraform or OpenTofu plan before `apply` (`--candidate` takes `terraform show -json` output or raw policy JSON, not `.tf` HCL):

```sh
terraform plan -out=tfplan.bin
terraform show -json tfplan.bin > tfplan.json
paperlock scan --candidate tfplan.json --expected-org acme --sarif-out paperlock.sarif
```

If cloud and GitHub credentials live with separate teams, export snapshots separately (files are written `0600`) and run the check offline:

```sh
paperlock collect cloud --aws --gcp-project prod-42 -o cloud-bundle.json
paperlock collect github --from-cloud-bundle cloud-bundle.json -o github-bundle.json
paperlock scan --cloud-bundle cloud-bundle.json --github-bundle github-bundle.json --expected-org acme
```

## What It Checks

`paperlock` evaluates AWS IAM trust policies, Microsoft Entra / Azure ARM Federated Identity Credentials (including Flexible FIC `claimsMatchingExpression`), and Google Cloud Workload Identity Federation (`cel-go` provider conditions intersected with Service Account IAM bindings) against GitHub governance:

- **Environment locks:** missing (`404`) environments, `0` required reviewers, `prevent_self_review: false`, `environment:prod*` wildcards, and `protected_branches` policies where a secondary branch has a deletion-only rule with `0` PR approvals.
- **Branch and tag locks:** unprotected refs, direct force-pushes, classic `bypass_pull_request_allowances`, and ruleset `bypass_actors` granting `always` or `pull_request` (0-approval merge) bypass to `Write`/`Maintain` roles, Teams, GitHub Apps, or Deploy Keys.
- **Cloud policy traps:** AWS `ForAllValues:StringEquals` and `*IfExists` vacuous passes when optional claims like `environment` are omitted from the JWT, missing or wildcard `aud` checks, unanchored `StringLike` prefixes (`repo:acme/app*` matching `acme/app-sandbox`), and GCP split-brain WIF pool vs. Service Account bindings.
- **Reusable workflows and custom claims:** `job_workflow_ref` policies that forget to pin the caller `repository` and `ref`, self-editable org custom properties (`org_and_repo_actors`), custom OIDC `sub` template drift (`include_claim_keys`), deleted repos still trusted by mutable name, and trusts pointing outside `--expected-org`.
- **Wide dev/PR roles:** read-only `terraform plan` roles trusting `refs/heads/*` or `pull_request` are reported without failing CI, escalating to `exit 1` only if reachable from an ungated `pull_request_target` / `workflow_run` workflow on a public repo or attached to write/admin cloud permissions.

## Exit Codes and Limits

| Code | Meaning |
| ---: | :--- |
| `0` | All evaluated locks hold (or no GitHub OIDC identities were found in the input). |
| `1` | Broken lock (`paper-lock`), untrusted org (`foreign-trust`), or exposed wide role (`broad-trust`). |
| `2` | Incomplete visibility (`unverified`): missing API permissions, uncomputed Terraform `after_unknown` fields, or opaque policy conditions. |
| `3` | CLI flag, file, or network error. |

`paperlock` does not guess when data is missing. Non-OIDC IAM conditions (`aws:SourceIp`, `aws:PrincipalTag`), CEL expressions it cannot invert statically, and `403` responses resolve to `exit 2` unless a concrete unreviewed token already proves exposure. Workflow inspection checks triggers, `id-token: write`, and job `environment` blocks, not shell script dataflow. Built-in `OrganizationAdmin` and Repository Admin (`RepositoryRole: 5`) ruleset bypasses are not flagged because repo admins can edit rulesets directly.

## License

Apache 2.0. See [LICENSE](LICENSE).
