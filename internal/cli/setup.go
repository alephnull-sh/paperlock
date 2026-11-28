package cli

import (
	"fmt"
	"io"
	"strings"

	"github.com/spf13/cobra"
)

func newSetupCmd(stdout io.Writer) *cobra.Command {
	return &cobra.Command{
		Use:       "setup [aws|azure|gcp|github|all]",
		Short:     "Print minimal read-only IAM, Graph, GCP, and GitHub permissions for paperlock",
		ValidArgs: []string{"aws", "azure", "gcp", "github", "all"},
		Args:      cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			target := "all"
			if len(args) == 1 {
				target = strings.ToLower(strings.TrimSpace(args[0]))
			}
			switch target {
			case "aws":
				_, _ = io.WriteString(stdout, setupAWSGuide)
			case "azure":
				_, _ = io.WriteString(stdout, setupAzureGuide)
			case "gcp":
				_, _ = io.WriteString(stdout, setupGCPGuide)
			case "github":
				_, _ = io.WriteString(stdout, setupGitHubGuide)
			case "all":
				_, _ = io.WriteString(stdout, setupAWSGuide+"\n"+setupAzureGuide+"\n"+setupGCPGuide+"\n"+setupGitHubGuide)
			default:
				return fmt.Errorf("unknown setup target %q (expected aws, azure, gcp, github, or all)", target)
			}
			return nil
		},
	}
}

const setupAWSGuide = `=== AWS IAM (Read-Only Least-Privilege Policy) ===
Attach this read-only policy to your auditor IAM role (no GetRole or GetPolicyVersion fan-out required):

{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "PaperlockReadOnlyOIDCAudit",
      "Effect": "Allow",
      "Action": [
        "iam:ListOpenIDConnectProviders",
        "iam:GetOpenIDConnectProvider",
        "iam:ListRoles",
        "iam:ListAttachedRolePolicies"
      ],
      "Resource": "*"
    }
  ]
}
`

const setupAzureGuide = `=== Microsoft Entra ID + Azure ARM (Read-Only) ===
1. Entra App Registrations (Graph /beta classic + Flexible FICs):
   Grant Microsoft Graph Application permission (or Directory role):
     - Application.Read.All  (or Directory role: "Application Administrator" / "Global Reader")

2. Subscription User-Assigned Managed Identities (ARM 2025-01-31-preview):
   Assign built-in RBAC role on target subscription(s):
     az role assignment create \
       --assignee <principal-id> \
       --role "Reader" \
       --scope "/subscriptions/<subscription-id>"
`

const setupGCPGuide = `=== Google Cloud Workload Identity Federation (Read-Only) ===
Grant a minimal custom role (or predefined IAM Reviewer + WIF Viewer) on target project(s):

Required permissions:
  - resourcemanager.projects.get
  - resourcemanager.projects.getIamPolicy
  - iam.workloadIdentityPools.list
  - iam.workloadIdentityPoolProviders.list
  - iam.serviceAccounts.list
  - iam.serviceAccounts.getIamPolicy

Example gcloud bindings:
  gcloud projects add-iam-policy-binding <project-id> \
    --member="serviceAccount:<auditor-sa>" \
    --role="roles/iam.workloadIdentityPoolViewer"
  gcloud projects add-iam-policy-binding <project-id> \
    --member="serviceAccount:<auditor-sa>" \
    --role="roles/iam.securityReviewer"
`

const setupGitHubGuide = `=== GitHub Fine-Grained PAT / GitHub App Permissions (Read-Only) ===
Repository permissions:
  - Metadata:       Read-only  (required; also unlocks Repository Rulesets!)
  - Actions:        Read-only  (reads Environments & OIDC custom sub templates)
  - Contents:       Read-only  (reads .github/workflows/*.yml on private repos when needed)
  - Administration: Read-only  (required ONLY to verify classic Branch Protection; not needed if using Rulesets)

Organization permissions:
  - Custom properties: Read-only  (verifies values_editable_by on April 2026 OIDC custom properties)
  - Administration:    Read-only  (reads org-level OIDC custom sub claim templates)
`
