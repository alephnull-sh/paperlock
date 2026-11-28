terraform {
  required_version = ">= 1.5.0"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = ">= 5.0"
    }
  }
}

variable "github_repo" {
  type    = string
  default = "alephnull-sh/paperlock"
}

variable "github_owner_id" {
  type    = string
  default = "152649220"
}

variable "github_repo_id" {
  type    = string
  default = "1475197463"
}

variable "create_oidc_provider" {
  type        = bool
  default     = true
  description = "Set to false if token.actions.githubusercontent.com already exists in this AWS account"
}

data "aws_iam_openid_connect_provider" "existing" {
  count = var.create_oidc_provider ? 0 : 1
  url   = "https://token.actions.githubusercontent.com"
}

resource "aws_iam_openid_connect_provider" "github" {
  count           = var.create_oidc_provider ? 1 : 0
  url             = "https://token.actions.githubusercontent.com"
  client_id_list  = ["sts.amazonaws.com"]
  thumbprint_list = ["6938fd4d98bab03faadb97b34396831e3780aea1"]
}

locals {
  oidc_arn    = var.create_oidc_provider ? aws_iam_openid_connect_provider.github[0].arn : data.aws_iam_openid_connect_provider.existing[0].arn
  owner_login = split("/", var.github_repo)[0]
  repo_name   = split("/", var.github_repo)[1]
}

# 1. Read-Only Auditor Role (supports both legacy and July 2026 immutable sub formats, pinned to repository_id)
resource "aws_iam_role" "paperlock_auditor" {
  name = "paperlock-ci-auditor"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid    = "AllowPaperlockLiveLabEnv"
      Effect = "Allow"
      Principal = {
        Federated = local.oidc_arn
      }
      Action = "sts:AssumeRoleWithWebIdentity"
      Condition = {
        StringEquals = {
          "token.actions.githubusercontent.com:aud"           = "sts.amazonaws.com"
          "token.actions.githubusercontent.com:repository_id" = var.github_repo_id
          "token.actions.githubusercontent.com:sub" = [
            "repo:${var.github_repo}:environment:live-lab",
            "repo:${local.owner_login}@${var.github_owner_id}/${local.repo_name}@${var.github_repo_id}:environment:live-lab"
          ]
        }
      }
    }]
  })
}

resource "aws_iam_role_policy" "paperlock_auditor_readonly" {
  name = "paperlock-readonly-oidc-audit"
  role = aws_iam_role.paperlock_auditor.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect = "Allow"
      Action = [
        "iam:ListOpenIDConnectProviders",
        "iam:GetOpenIDConnectProvider",
        "iam:ListRoles",
        "iam:ListAttachedRolePolicies"
      ]
      Resource = "*"
    }]
  })
}

# 2. Dummy Fixture A (0 permissions attached): Hollow Environment Paper Lock (`environment:unprotected-lab`)
resource "aws_iam_role" "fixture_hollow_env" {
  name = "paperlock-lab-hollow-env"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Federated = local.oidc_arn }
      Action    = "sts:AssumeRoleWithWebIdentity"
      Condition = {
        StringEquals = {
          "token.actions.githubusercontent.com:aud" = "sts.amazonaws.com"
          "token.actions.githubusercontent.com:sub" = [
            "repo:${var.github_repo}:environment:unprotected-lab",
            "repo:${local.owner_login}@${var.github_owner_id}/${local.repo_name}@${var.github_repo_id}:environment:unprotected-lab"
          ]
        }
      }
    }]
  })
}

# 3. Dummy Fixture B (0 permissions attached): `ForAllValues:StringEquals` Vacuous-Truth Bypass on `environment`
resource "aws_iam_role" "fixture_vacuous_forall" {
  name = "paperlock-lab-vacuous-forall"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Federated = local.oidc_arn }
      Action    = "sts:AssumeRoleWithWebIdentity"
      Condition = {
        StringEquals = {
          "token.actions.githubusercontent.com:aud"           = "sts.amazonaws.com"
          "token.actions.githubusercontent.com:repository_id" = var.github_repo_id
        }
        "ForAllValues:StringEquals" = {
          "token.actions.githubusercontent.com:environment" = "never-exists-prod"
        }
      }
    }]
  })
}

output "PAPERLOCK_LAB_AWS_AUDITOR_ROLE_ARN" {
  value = aws_iam_role.paperlock_auditor.arn
}

output "PAPERLOCK_LAB_AWS_HOLLOW_ENV_ROLE_ARN" {
  value = aws_iam_role.fixture_hollow_env.arn
}

output "PAPERLOCK_LAB_AWS_VACUOUS_ROLE_ARN" {
  value = aws_iam_role.fixture_vacuous_forall.arn
}
