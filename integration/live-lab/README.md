# `paperlock` 3-Cloud Disposable Live Lab (Zero Static Secrets)

This directory provisions a **$0.00 control-plane-only** validation lab across disposable **AWS**, **Azure**, and **Google Cloud** sandboxes, federated directly to `alephnull-sh/paperlock` via GitHub Actions OIDC (`environment:live-lab`).

## Security Design of the Lab

1. **Zero static keys or secrets:** Authentication uses short-lived GitHub Actions OIDC JWTs only.
2. **Zero permissions on dummy target identities:** Every intentionally misconfigured test role, Entra Application, UAMI, and GCP Service Account has **zero cloud permissions attached** — even the intentionally exposed test fixtures cannot read or modify any resource in your cloud account.
3. **Read-only auditor identity:** The `paperlock-ci-auditor` identity in each cloud holds strictly the minimal read-only permissions documented in `paperlock setup` and is locked to `repository_id == 1475197463` (`alephnull-sh/paperlock`) + `environment:live-lab`.

## Provisioning Steps (5 Minutes)

### 1. AWS Sandbox (`integration/live-lab/aws`)
```sh
terraform -chdir=integration/live-lab/aws init
terraform -chdir=integration/live-lab/aws apply
```
Record Terraform outputs:
- `PAPERLOCK_LAB_AWS_AUDITOR_ROLE_ARN`
- `PAPERLOCK_LAB_AWS_VACUOUS_ROLE_ARN`
- `PAPERLOCK_LAB_AWS_HOLLOW_ENV_ROLE_ARN`

### 2. Azure Sandbox (`integration/live-lab/azure`)
```sh
az login
terraform -chdir=integration/live-lab/azure init
terraform -chdir=integration/live-lab/azure apply -var="subscription_id=<YOUR_SUB_ID>"
```
Record Terraform outputs:
- `PAPERLOCK_LAB_AZURE_CLIENT_ID`
- `PAPERLOCK_LAB_AZURE_TENANT_ID`
- `PAPERLOCK_LAB_AZURE_SUBSCRIPTION_ID`

### 3. GCP Sandbox (`integration/live-lab/gcp`)
```sh
gcloud auth application-default login
terraform -chdir=integration/live-lab/gcp init
terraform -chdir=integration/live-lab/gcp apply -var="project_id=<YOUR_GCP_PROJECT_ID>"
```
Record Terraform outputs:
- `PAPERLOCK_LAB_GCP_PROJECT_ID`
- `PAPERLOCK_LAB_GCP_WIF_PROVIDER`
- `PAPERLOCK_LAB_GCP_AUDITOR_SA`

### 4. Configure Non-Secret GitHub Repository Variables
Set the outputs above as **Repository Variables** (`Settings -> Secrets and variables -> Actions -> Variables`) on `alephnull-sh/paperlock` (all values are public resource identifiers, not secrets) and trigger `.github/workflows/live-lab.yml`.
