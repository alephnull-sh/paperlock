# Live Multi-Cloud Test Lab

Terraform configs for testing `paperlock` against real AWS, Azure, and GCP sandbox accounts from `.github/workflows/live-lab.yml`.

Authentication uses GitHub Actions OIDC (`environment:live-lab`) with no stored cloud keys. Every intentionally misconfigured test role, Entra app, Managed Identity, and GCP Service Account has zero cloud permissions attached; the `paperlock-ci-auditor` identities hold only the read-only permissions printed by `paperlock setup`.

## Setup

### AWS (`integration/live-lab/aws`)
```sh
terraform -chdir=integration/live-lab/aws init
terraform -chdir=integration/live-lab/aws apply
```

### Azure (`integration/live-lab/azure`)
```sh
az login
terraform -chdir=integration/live-lab/azure init
terraform -chdir=integration/live-lab/azure apply -var="subscription_id=<sub-id>"
```

### GCP (`integration/live-lab/gcp`)
```sh
gcloud auth application-default login
terraform -chdir=integration/live-lab/gcp init
terraform -chdir=integration/live-lab/gcp apply -var="project_id=<project-id>"
```

Copy the Terraform outputs (`PAPERLOCK_LAB_*`, all public resource IDs/ARNs) into **Settings -> Secrets and variables -> Actions -> Variables** on the repository, then run `.github/workflows/live-lab.yml` via `workflow_dispatch`. Run `terraform destroy` in each directory when finished.
