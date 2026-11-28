terraform {
  required_version = ">= 1.5.0"
  required_providers {
    google = {
      source  = "hashicorp/google"
      version = ">= 5.0"
    }
  }
}

provider "google" {
  project = var.project_id
}

variable "project_id" {
  type = string
}

variable "github_repo" {
  type    = string
  default = "alephnull-sh/paperlock"
}

variable "github_repo_id" {
  type    = string
  default = "1475197463"
}

data "google_project" "current" {
  project_id = var.project_id
}

resource "google_iam_workload_identity_pool" "lab_pool" {
  workload_identity_pool_id = "paperlock-lab-pool"
  display_name              = "paperlock live lab pool"
}

# Split-brain WIF provider: checks only repository_owner, leaving branch/env gating to bindings!
resource "google_iam_workload_identity_pool_provider" "github" {
  workload_identity_pool_id          = google_iam_workload_identity_pool.lab_pool.workload_identity_pool_id
  workload_identity_pool_provider_id = "github-oidc"
  attribute_mapping = {
    "google.subject"       = "assertion.sub"
    "attribute.repository" = "assertion.repository"
    "attribute.repo_env"   = "assertion.repository_id + ':' + assertion.environment"
  }
  attribute_condition = "assertion.repository_owner == '${split("/", var.github_repo)[0]}'"
  oidc {
    issuer_uri = "https://token.actions.githubusercontent.com"
  }
}

# 1. Read-Only Auditor Service Account (locked strictly to repository_id + environment:live-lab)
resource "google_service_account" "auditor" {
  account_id   = "paperlock-ci-auditor"
  display_name = "paperlock read-only CI auditor"
}

resource "google_project_iam_member" "auditor_wif_viewer" {
  project = var.project_id
  role    = "roles/iam.workloadIdentityPoolViewer"
  member  = "serviceAccount:${google_service_account.auditor.email}"
}

resource "google_project_iam_member" "auditor_sec_reviewer" {
  project = var.project_id
  role    = "roles/iam.securityReviewer"
  member  = "serviceAccount:${google_service_account.auditor.email}"
}

resource "google_service_account_iam_member" "auditor_impersonate" {
  service_account_id = google_service_account.auditor.name
  role               = "roles/iam.workloadIdentityUser"
  member             = "principalSet://iam.googleapis.com/${google_iam_workload_identity_pool.lab_pool.name}/attribute.repo_env/${var.github_repo_id}:live-lab"
}

# 2. Dummy Fixture SA (0 permissions attached): Split-brain repo-wide binding (`attribute.repository`)!
resource "google_service_account" "fixture_split_brain" {
  account_id   = "paperlock-lab-split-brain"
  display_name = "paperlock zero-permission split-brain fixture"
}

resource "google_service_account_iam_member" "fixture_impersonate" {
  service_account_id = google_service_account.fixture_split_brain.name
  role               = "roles/iam.workloadIdentityUser"
  member             = "principalSet://iam.googleapis.com/${google_iam_workload_identity_pool.lab_pool.name}/attribute.repository/${var.github_repo}"
}

output "PAPERLOCK_LAB_GCP_PROJECT_ID" {
  value = var.project_id
}

output "PAPERLOCK_LAB_GCP_WIF_PROVIDER" {
  value = google_iam_workload_identity_pool_provider.github.name
}

output "PAPERLOCK_LAB_GCP_AUDITOR_SA" {
  value = google_service_account.auditor.email
}
