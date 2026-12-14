package resolver

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/alephnull-sh/paperlock/internal/domain"
)

func strPtr(s string) *string { return &s }

func TestEvaluate_CrossPlaneMatrix(t *testing.T) {
	created := time.Date(2025, 1, 10, 0, 0, 0, 0, time.UTC)

	snapshot := domain.GitHubSnapshot{
		SchemaVersion: domain.VCSBundleSchemaV1,
		Orgs: map[string]domain.Evidence[domain.OrgGovernance]{
			"acme": domain.Verified(domain.OrgGovernance{
				Login:               "acme",
				ID:                  98123,
				OIDCSubjectTemplate: domain.Verified(domain.OIDCSubjectCustomization{UseDefault: true}),
				CustomPropertiesSchema: map[string]domain.Evidence[domain.CustomPropertySchema]{
					"deploy_tier": domain.Verified(domain.CustomPropertySchema{
						PropertyName:     "deploy_tier",
						ValuesEditableBy: domain.EditableByOrgAndRepoActors,
					}),
				},
			}),
		},
		Repos: map[string]domain.Evidence[domain.RepoGovernance]{
			// 1. Hollow `prod` environment (0 reviewers + all_branches), even though `main` is protected!
			"acme/infra-hollow-env": domain.Verified(domain.RepoGovernance{
				Owner:               "acme",
				Name:                "infra-hollow-env",
				FullName:            "acme/infra-hollow-env",
				ID:                  1001,
				OwnerID:             98123,
				Private:             true,
				DefaultBranch:       "main",
				CreatedAt:           created,
				OIDCSubjectTemplate: domain.Verified(domain.OIDCSubjectCustomization{UseDefault: true}),
				Branches: map[string]domain.Evidence[domain.RefProtection]{
					"main": domain.Verified(domain.RefProtection{
						Protected:                true,
						RequiresPullRequest:      true,
						RequiredApprovingReviews: 2,
					}),
				},
				Environments: map[string]domain.Evidence[domain.EnvironmentConfig]{
					"prod": domain.Verified(domain.EnvironmentConfig{
						Name:                   "prod",
						RequiredReviewersCount: 0,
						BranchPolicyMode:       domain.EnvBranchPolicyAllBranches,
					}),
				},
			}),

			// 2. Properly gated CD environment: 0 manual env reviewers, locked exclusively to PR-reviewed `main`!
			"acme/infra-branch-locked-env": domain.Verified(domain.RepoGovernance{
				Owner:               "acme",
				Name:                "infra-branch-locked-env",
				FullName:            "acme/infra-branch-locked-env",
				ID:                  1002,
				OwnerID:             98123,
				Private:             true,
				DefaultBranch:       "main",
				CreatedAt:           created,
				OIDCSubjectTemplate: domain.Verified(domain.OIDCSubjectCustomization{UseDefault: true}),
				Branches: map[string]domain.Evidence[domain.RefProtection]{
					"main": domain.Verified(domain.RefProtection{
						Protected:                true,
						RequiresPullRequest:      true,
						RequiredApprovingReviews: 1,
					}),
				},
				Environments: map[string]domain.Evidence[domain.EnvironmentConfig]{
					"prod": domain.Verified(domain.EnvironmentConfig{
						Name:                   "prod",
						RequiredReviewersCount: 0,
						BranchPolicyMode:       domain.EnvBranchPolicyCustomPatterns,
						CustomBranchPolicies:   []domain.DeploymentRefPattern{{Pattern: "main", RefType: "branch"}},
					}),
				},
			}),

			// 3. Repo configured with a custom OIDC `sub` claim template (`include_claim_keys`).
			"acme/payments": domain.Verified(domain.RepoGovernance{
				Owner:         "acme",
				Name:          "payments",
				FullName:      "acme/payments",
				ID:            441902,
				OwnerID:       98123,
				Private:       true,
				DefaultBranch: "main",
				CreatedAt:     created,
				OIDCSubjectTemplate: domain.Verified(domain.OIDCSubjectCustomization{
					UseDefault:       false,
					IncludeClaimKeys: []string{"repo", "context", "repository_owner_id"},
				}),
				Branches: map[string]domain.Evidence[domain.RefProtection]{
					"main": domain.Verified(domain.RefProtection{
						Protected:                true,
						RequiresPullRequest:      true,
						RequiredApprovingReviews: 1,
					}),
				},
			}),

			// 4. Public SDK repo with `pull_request_target` + `id-token: write`.
			"acme/public-sdk": domain.Verified(domain.RepoGovernance{
				Owner:               "acme",
				Name:                "public-sdk",
				FullName:            "acme/public-sdk",
				ID:                  2001,
				OwnerID:             98123,
				Private:             false,
				DefaultBranch:       "main",
				CreatedAt:           created,
				OIDCSubjectTemplate: domain.Verified(domain.OIDCSubjectCustomization{UseDefault: true}),
				Workflows: domain.Verified([]domain.WorkflowSignal{
					{
						Path:                 ".github/workflows/release.yml",
						GrantsIDTokenWrite:   true,
						HasUngatedIDToken:    true,
						HasPullRequestTarget: true,
					},
				}),
			}),

			// 5. Legacy repo whose classic branch protection returned 403 (`StateUnverified`).
			"acme/legacy-ops": domain.Verified(domain.RepoGovernance{
				Owner:               "acme",
				Name:                "legacy-ops",
				FullName:            "acme/legacy-ops",
				ID:                  3001,
				OwnerID:             98123,
				Private:             true,
				DefaultBranch:       "main",
				CreatedAt:           created,
				OIDCSubjectTemplate: domain.Verified(domain.OIDCSubjectCustomization{UseDefault: true}),
				Branches: map[string]domain.Evidence[domain.RefProtection]{
					"main": domain.Unverified[domain.RefProtection]("HTTP 403: Resource not accessible by integration (requires Administration: read)"),
				},
			}),

			// 6. Deleted repo (`StateMissing`) still trusted by mutable name.
			"acme/decommissioned-svc": domain.Missing[domain.RepoGovernance]("HTTP 404: Not Found"),
		},
	}

	identities := []domain.CloudIdentity{
		{
			Provider:  domain.ProviderAWS,
			ID:        "arn:aws:iam::111122223333:role/prod-hollow-env",
			Name:      "prod-hollow-env",
			Privilege: domain.PrivilegeAdmin,
			AWS: &domain.AWSRoleTrust{
				RoleARN: "arn:aws:iam::111122223333:role/prod-hollow-env",
				AssumeRolePolicyDocument: json.RawMessage(`{
					"Version": "2012-10-17",
					"Statement": [{
						"Effect": "Allow",
						"Principal": {"Federated": "arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com"},
						"Action": "sts:AssumeRoleWithWebIdentity",
						"Condition": {
							"StringEquals": {
								"token.actions.githubusercontent.com:aud": "sts.amazonaws.com",
								"token.actions.githubusercontent.com:sub": "repo:acme/infra-hollow-env:environment:prod"
							}
						}
					}]
				}`),
			},
		},
		{
			Provider: domain.ProviderAWS,
			ID:       "arn:aws:iam::111122223333:role/prod-branch-locked",
			Name:     "prod-branch-locked",
			AWS: &domain.AWSRoleTrust{
				RoleARN: "arn:aws:iam::111122223333:role/prod-branch-locked",
				AssumeRolePolicyDocument: json.RawMessage(`{
					"Version": "2012-10-17",
					"Statement": [{
						"Effect": "Allow",
						"Principal": {"Federated": "arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com"},
						"Action": "sts:AssumeRoleWithWebIdentity",
						"Condition": {
							"StringEquals": {
								"token.actions.githubusercontent.com:aud": "sts.amazonaws.com",
								"token.actions.githubusercontent.com:sub": "repo:acme/infra-branch-locked-env:environment:prod"
							}
						}
					}]
				}`),
			},
		},
		{
			Provider:  domain.ProviderAWS,
			ID:        "arn:aws:iam::111122223333:role/tf-plan-readonly",
			Name:      "tf-plan-readonly",
			Privilege: domain.PrivilegeReadOnly,
			AWS: &domain.AWSRoleTrust{
				RoleARN: "arn:aws:iam::111122223333:role/tf-plan-readonly",
				AssumeRolePolicyDocument: json.RawMessage(`{
					"Version": "2012-10-17",
					"Statement": [{
						"Effect": "Allow",
						"Principal": {"Federated": "arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com"},
						"Action": "sts:AssumeRoleWithWebIdentity",
						"Condition": {
							"StringEquals": {
								"token.actions.githubusercontent.com:aud": "sts.amazonaws.com"
							},
							"StringLike": {
								"token.actions.githubusercontent.com:sub": "repo:acme/infra-branch-locked-env:ref:refs/heads/*"
							}
						}
					}]
				}`),
			},
		},
		{
			Provider: domain.ProviderAzure,
			ID:       "azure:app/payments-deployer",
			Name:     "payments-deployer",
			Azure: &domain.AzureTrustSpec{
				ApplicationID: "app-payments",
				Credentials: []domain.AzureFederatedCredential{
					{
						Name:      "custom-sub-drift",
						Issuer:    domain.GitHubActionsIssuer,
						Audiences: []string{"api://AzureADTokenExchange"},
						ClaimsMatchingExpression: &domain.AzureClaimsMatchingExprSpec{
							LanguageVersion: 1,
							Value:           "claims['sub'] eq 'repo:acme/payments:ref:refs/heads/main'",
						},
					},
					{
						Name:      "wfx-ci-backdoor",
						Issuer:    domain.GitHubActionsIssuer,
						Subject:   strPtr("repo:wfx-c2-org/exfil:ref:refs/heads/main"),
						Audiences: []string{"api://AzureADTokenExchange"},
					},
				},
			},
		},
		{
			Provider: domain.ProviderGCP,
			ID:       "gcp:sa/ci-release@prod-42.iam.gserviceaccount.com",
			Name:     "ci-release",
			GCP: &domain.GCPWorkloadTrust{
				ProjectID:     "prod-42",
				ProjectNumber: "123456789012",
				PoolID:        "gh-pool",
				ProviderID:    "gh-prov",
				IssuerURI:     domain.GitHubActionsIssuer,
				AttributeMap: map[string]string{
					"google.subject":       "assertion.sub",
					"attribute.repository": "assertion.repository",
				},
				Bindings: []domain.GCPIAMBinding{
					{
						Role:   "roles/iam.workloadIdentityUser",
						Member: "principalSet://iam.googleapis.com/projects/123456789012/locations/global/workloadIdentityPools/gh-pool/attribute.repository/acme/public-sdk",
					},
				},
			},
		},
		{
			Provider: domain.ProviderAzure,
			ID:       "azure:uami/id-custom-prop-prod",
			Name:     "id-custom-prop-prod",
			Azure: &domain.AzureTrustSpec{
				Credentials: []domain.AzureFederatedCredential{
					{
						Name:      "tier-prod-ffic",
						Issuer:    domain.GitHubActionsIssuer,
						Audiences: []string{"api://AzureADTokenExchange"},
						ClaimsMatchingExpression: &domain.AzureClaimsMatchingExprSpec{
							LanguageVersion: 1,
							Value:           "claims['repository_owner'] eq 'acme' and claims['deploy_tier'] eq 'prod'",
						},
					},
				},
			},
		},
		{
			Provider: domain.ProviderAWS,
			ID:       "arn:aws:iam::111122223333:role/legacy-ops",
			Name:     "legacy-ops",
			AWS: &domain.AWSRoleTrust{
				RoleARN: "arn:aws:iam::111122223333:role/legacy-ops",
				AssumeRolePolicyDocument: json.RawMessage(`{
					"Version": "2012-10-17",
					"Statement": [{
						"Effect": "Allow",
						"Principal": {"Federated": "arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com"},
						"Action": "sts:AssumeRoleWithWebIdentity",
						"Condition": {
							"StringEquals": {
								"token.actions.githubusercontent.com:aud": "sts.amazonaws.com",
								"token.actions.githubusercontent.com:sub": "repo:acme/legacy-ops:ref:refs/heads/main"
							}
						}
					}]
				}`),
			},
		},
		{
			Provider: domain.ProviderAWS,
			ID:       "arn:aws:iam::111122223333:role/decommissioned",
			Name:     "decommissioned",
			AWS: &domain.AWSRoleTrust{
				RoleARN: "arn:aws:iam::111122223333:role/decommissioned",
				AssumeRolePolicyDocument: json.RawMessage(`{
					"Version": "2012-10-17",
					"Statement": [{
						"Effect": "Allow",
						"Principal": {"Federated": "arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com"},
						"Action": "sts:AssumeRoleWithWebIdentity",
						"Condition": {
							"StringEquals": {
								"token.actions.githubusercontent.com:aud": "sts.amazonaws.com",
								"token.actions.githubusercontent.com:sub": "repo:acme/decommissioned-svc:ref:refs/heads/main"
							}
						}
					}]
				}`),
			},
		},
	}

	report, err := Evaluate(identities, snapshot, Options{
		ExpectedOrgs: []string{"acme"},
		Now:          time.Date(2026, 11, 27, 21, 0, 0, 0, time.UTC),
	})
	if err != nil {
		t.Fatalf("Evaluate failed: %v", err)
	}
	if report.ExitCode != 1 {
		t.Fatalf("expected ExitCode=1 due to gated findings, got %d", report.ExitCode)
	}

	byName := make(map[string]domain.IdentityResult, len(report.Results))
	for _, r := range report.Results {
		byName[r.Identity.Name] = r
	}

	r1 := byName["prod-hollow-env"]
	if r1.WorstClass != domain.ClassPaperLock || !r1.Gated || r1.Findings[0].Defect != domain.DefectEmptyEnvironmentGate {
		t.Fatalf("prod-hollow-env unexpected result: %+v", r1)
	}

	r2 := byName["prod-branch-locked"]
	if r2.WorstClass != domain.ClassVerified || r2.WorstTier != domain.TierReviewedGate || r2.Gated {
		t.Fatalf("prod-branch-locked should be verified reviewed-gate, got %+v", r2)
	}

	r3 := byName["tf-plan-readonly"]
	if r3.WorstClass != domain.ClassBroadTrust || r3.Gated {
		t.Fatalf("tf-plan-readonly should be non-gated broad-trust, got %+v", r3)
	}

	r4 := byName["payments-deployer"]
	if r4.WorstClass != domain.ClassForeignTrust || !r4.Gated || len(r4.Findings) != 2 {
		t.Fatalf("payments-deployer unexpected result: %+v", r4)
	}
	if r4.Findings[0].Defect != domain.DefectCustomSubTemplateDrift {
		t.Fatalf("expected first credential finding to be custom-sub-template-drift, got %+v", r4.Findings[0])
	}
	if r4.Findings[1].Defect != domain.DefectForeignOrgTrust {
		t.Fatalf("expected second credential finding to be foreign-org-trust, got %+v", r4.Findings[1])
	}

	r5 := byName["ci-release"]
	if r5.WorstTier != domain.TierInternetReachable || !r5.Gated || r5.Findings[0].Defect != domain.DefectPublicPRTargetOIDC {
		t.Fatalf("ci-release unexpected result: %+v", r5)
	}

	r6 := byName["id-custom-prop-prod"]
	if r6.WorstClass != domain.ClassPaperLock || r6.Findings[0].Defect != domain.DefectSelfEditableCustomProp {
		t.Fatalf("id-custom-prop-prod unexpected result: %+v", r6)
	}

	r7 := byName["legacy-ops"]
	if r7.WorstClass != domain.ClassUnverified || r7.WorstTier != domain.TierUnverified || r7.Gated {
		t.Fatalf("legacy-ops must be unverified and non-gated, got %+v", r7)
	}

	r8 := byName["decommissioned"]
	if r8.WorstClass != domain.ClassPaperLock || r8.Findings[0].Defect != domain.DefectDeletedMutableTarget || !r8.Gated {
		t.Fatalf("decommissioned unexpected result: %+v", r8)
	}
}

func TestEvaluate_AdversarialReusableWorkflowsWildcardEnvProtectedBranchesAndOpaqueCEL(t *testing.T) {
	snapshot := domain.GitHubSnapshot{
		Orgs: map[string]domain.Evidence[domain.OrgGovernance]{
			"acme": domain.Verified(domain.OrgGovernance{
				Login:               "acme",
				ID:                  98123,
				OIDCSubjectTemplate: domain.Verified(domain.OIDCSubjectCustomization{UseDefault: true}),
			}),
		},
		Repos: map[string]domain.Evidence[domain.RepoGovernance]{
			// Public shared reusable workflow repo with reviewed `main`
			"acme/public-workflows": domain.Verified(domain.RepoGovernance{
				Owner:               "acme",
				Name:                "public-workflows",
				FullName:            "acme/public-workflows",
				ID:                  1101,
				OwnerID:             98123,
				Private:             false,
				DefaultBranch:       "main",
				OIDCSubjectTemplate: domain.Verified(domain.OIDCSubjectCustomization{UseDefault: true}),
				Branches: map[string]domain.Evidence[domain.RefProtection]{
					"main": domain.Verified(domain.RefProtection{
						Protected:                true,
						RequiresPullRequest:      true,
						RequiredApprovingReviews: 1,
					}),
				},
				Workflows: domain.Verified([]domain.WorkflowSignal{}),
			}),
			// Private shared reusable workflow repo with reviewed `main` AND unprotected `dev`
			"acme/private-workflows": domain.Verified(domain.RepoGovernance{
				Owner:               "acme",
				Name:                "private-workflows",
				FullName:            "acme/private-workflows",
				ID:                  1102,
				OwnerID:             98123,
				Private:             true,
				DefaultBranch:       "main",
				OIDCSubjectTemplate: domain.Verified(domain.OIDCSubjectCustomization{UseDefault: true}),
				Branches: map[string]domain.Evidence[domain.RefProtection]{
					"main": domain.Verified(domain.RefProtection{
						Protected:                true,
						RequiresPullRequest:      true,
						RequiredApprovingReviews: 1,
					}),
					"dev": domain.Verified(domain.RefProtection{
						Protected: false,
					}),
				},
			}),
			// App repo with reviewed `main`, a 0-review `dev/*` deletion-only ruleset, a `protected_branches` prod env, and a human-reviewed `staging` env!
			"acme/app": domain.Verified(domain.RepoGovernance{
				Owner:               "acme",
				Name:                "app",
				FullName:            "acme/app",
				ID:                  1103,
				OwnerID:             98123,
				Private:             true,
				DefaultBranch:       "main",
				OIDCSubjectTemplate: domain.Verified(domain.OIDCSubjectCustomization{UseDefault: true}),
				Branches: map[string]domain.Evidence[domain.RefProtection]{
					"main": domain.Verified(domain.RefProtection{
						Protected:                true,
						RequiresPullRequest:      true,
						RequiredApprovingReviews: 1,
					}),
				},
				BranchPatterns: []domain.PatternRefProtection{
					{
						Pattern: "dev/*",
						Protection: domain.RefProtection{
							Protected:                true,
							RequiresPullRequest:      false,
							RequiredApprovingReviews: 0,
							BlocksDeletions:          true,
						},
					},
				},
				Environments: map[string]domain.Evidence[domain.EnvironmentConfig]{
					"prod-prot-branches": domain.Verified(domain.EnvironmentConfig{
						Name:                   "prod-prot-branches",
						RequiredReviewersCount: 0,
						BranchPolicyMode:       domain.EnvBranchPolicyProtectedBranches,
					}),
					"staging-human-reviewed": domain.Verified(domain.EnvironmentConfig{
						Name:                   "staging-human-reviewed",
						RequiredReviewersCount: 2,
						PreventSelfReview:      true,
						BranchPolicyMode:       domain.EnvBranchPolicyAllBranches,
					}),
				},
			}),
		},
	}

	identities := []domain.CloudIdentity{
		// 1. Public `job_workflow_ref` without caller repo pin -> internet-reachable Paper Lock!
		{
			Provider: domain.ProviderAWS,
			ID:       "arn:aws:iam::111122223333:role/public-wf-only",
			Name:     "public-wf-only",
			AWS: &domain.AWSRoleTrust{
				RoleARN: "arn:aws:iam::111122223333:role/public-wf-only",
				AssumeRolePolicyDocument: json.RawMessage(`{
					"Version": "2012-10-17",
					"Statement": [{
						"Effect": "Allow",
						"Principal": {"Federated": "arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com"},
						"Action": "sts:AssumeRoleWithWebIdentity",
						"Condition": {
							"StringEquals": {
								"token.actions.githubusercontent.com:aud": "sts.amazonaws.com",
								"token.actions.githubusercontent.com:job_workflow_ref": "acme/public-workflows/.github/workflows/deploy.yml@refs/heads/main"
							}
						}
					}]
				}`),
			},
		},
		// 2. Same-repo pinned `repository == acme/app` + `job_workflow_ref` WITHOUT caller `ref` -> single-writer Paper Lock!
		{
			Provider: domain.ProviderAWS,
			ID:       "arn:aws:iam::111122223333:role/wf-no-caller-ref",
			Name:     "wf-no-caller-ref",
			AWS: &domain.AWSRoleTrust{
				RoleARN: "arn:aws:iam::111122223333:role/wf-no-caller-ref",
				AssumeRolePolicyDocument: json.RawMessage(`{
					"Version": "2012-10-17",
					"Statement": [{
						"Effect": "Allow",
						"Principal": {"Federated": "arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com"},
						"Action": "sts:AssumeRoleWithWebIdentity",
						"Condition": {
							"StringEquals": {
								"token.actions.githubusercontent.com:aud": "sts.amazonaws.com",
								"token.actions.githubusercontent.com:repository": "acme/app",
								"token.actions.githubusercontent.com:job_workflow_ref": "acme/private-workflows/.github/workflows/deploy.yml@refs/heads/main"
							}
						}
					}]
				}`),
			},
		},
		// 3. Both caller `sub == repo:acme/app:ref:refs/heads/main` AND `job_workflow_ref` `@refs/heads/main` locked -> Verified!
		{
			Provider: domain.ProviderAWS,
			ID:       "arn:aws:iam::111122223333:role/wf-fully-locked",
			Name:     "wf-fully-locked",
			AWS: &domain.AWSRoleTrust{
				RoleARN: "arn:aws:iam::111122223333:role/wf-fully-locked",
				AssumeRolePolicyDocument: json.RawMessage(`{
					"Version": "2012-10-17",
					"Statement": [{
						"Effect": "Allow",
						"Principal": {"Federated": "arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com"},
						"Action": "sts:AssumeRoleWithWebIdentity",
						"Condition": {
							"StringEquals": {
								"token.actions.githubusercontent.com:aud": "sts.amazonaws.com",
								"token.actions.githubusercontent.com:sub": "repo:acme/app:ref:refs/heads/main",
								"token.actions.githubusercontent.com:job_workflow_ref": "acme/private-workflows/.github/workflows/deploy.yml@refs/heads/main"
							}
						}
					}]
				}`),
			},
		},
		// 4. Wildcard environment `repo:acme/app:environment:prod*` -> Paper Lock (`wildcard-environment`)!
		{
			Provider: domain.ProviderAWS,
			ID:       "arn:aws:iam::111122223333:role/wildcard-env",
			Name:     "wildcard-env",
			AWS: &domain.AWSRoleTrust{
				RoleARN: "arn:aws:iam::111122223333:role/wildcard-env",
				AssumeRolePolicyDocument: json.RawMessage(`{
					"Version": "2012-10-17",
					"Statement": [{
						"Effect": "Allow",
						"Principal": {"Federated": "arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com"},
						"Action": "sts:AssumeRoleWithWebIdentity",
						"Condition": {
							"StringEquals": {"token.actions.githubusercontent.com:aud": "sts.amazonaws.com"},
							"StringLike": {"token.actions.githubusercontent.com:sub": "repo:acme/app:environment:prod*"}
						}
					}]
				}`),
			},
		},
		// 5. `protected_branches` environment with 0 reviewers defeated by 0-review `dev/*` ruleset -> Paper Lock!
		{
			Provider: domain.ProviderAWS,
			ID:       "arn:aws:iam::111122223333:role/prot-branches-env",
			Name:     "prot-branches-env",
			AWS: &domain.AWSRoleTrust{
				RoleARN: "arn:aws:iam::111122223333:role/prot-branches-env",
				AssumeRolePolicyDocument: json.RawMessage(`{
					"Version": "2012-10-17",
					"Statement": [{
						"Effect": "Allow",
						"Principal": {"Federated": "arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com"},
						"Action": "sts:AssumeRoleWithWebIdentity",
						"Condition": {
							"StringEquals": {
								"token.actions.githubusercontent.com:aud": "sts.amazonaws.com",
								"token.actions.githubusercontent.com:sub": "repo:acme/app:environment:prod-prot-branches"
							}
						}
					}]
				}`),
			},
		},
		// 6. Human-reviewed (`prevent_self_review: true`) environment with `all_branches` -> Non-gated advisory (`broad-trust`, Gated=false)!
		{
			Provider: domain.ProviderAWS,
			ID:       "arn:aws:iam::111122223333:role/human-reviewed-env",
			Name:     "human-reviewed-env",
			AWS: &domain.AWSRoleTrust{
				RoleARN: "arn:aws:iam::111122223333:role/human-reviewed-env",
				AssumeRolePolicyDocument: json.RawMessage(`{
					"Version": "2012-10-17",
					"Statement": [{
						"Effect": "Allow",
						"Principal": {"Federated": "arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com"},
						"Action": "sts:AssumeRoleWithWebIdentity",
						"Condition": {
							"StringEquals": {
								"token.actions.githubusercontent.com:aud": "sts.amazonaws.com",
								"token.actions.githubusercontent.com:sub": "repo:acme/app:environment:staging-human-reviewed"
							}
						}
					}]
				}`),
			},
		},
		// 7. Opaque GCP CEL `endsWith` -> MUST fail honestly to `unverified`, NEVER `verified`!
		{
			Provider: domain.ProviderGCP,
			ID:       "gcp:sa/opaque-cel@prod.iam.gserviceaccount.com",
			Name:     "opaque-cel",
			GCP: &domain.GCPWorkloadTrust{
				ProjectNumber: "111",
				PoolID:        "pool",
				ProviderID:    "prov",
				IssuerURI:     domain.GitHubActionsIssuer,
				AttributeMap:  map[string]string{"google.subject": "assertion.sub"},
				Condition:     "assertion.repository == 'acme/app' && assertion.sub.endsWith(':environment:unknown-env')",
				Bindings: []domain.GCPIAMBinding{
					{
						Role:   "roles/iam.workloadIdentityUser",
						Member: "principalSet://iam.googleapis.com/projects/111/locations/global/workloadIdentityPools/pool/*",
					},
				},
			},
		},
	}

	rep, err := Evaluate(identities, snapshot, Options{ExpectedOrgs: []string{"acme"}})
	if err != nil {
		t.Fatalf("Evaluate failed: %v", err)
	}

	byName := make(map[string]domain.IdentityResult, len(rep.Results))
	for _, r := range rep.Results {
		byName[r.Identity.Name] = r
	}

	if r := byName["public-wf-only"]; r.WorstClass != domain.ClassPaperLock || r.WorstTier != domain.TierInternetReachable || r.Findings[0].Defect != domain.DefectUnconstrainedWorkflowCaller {
		t.Fatalf("expected public-wf-only to be internet-reachable unconstrained-workflow-caller, got %+v", r)
	}
	if r := byName["wf-no-caller-ref"]; r.WorstClass != domain.ClassPaperLock || r.WorstTier != domain.TierSingleWriter || r.Findings[0].Defect != domain.DefectUnconstrainedWorkflowCaller {
		t.Fatalf("expected wf-no-caller-ref to be single-writer unconstrained-workflow-caller, got %+v", r)
	}
	if r := byName["wf-fully-locked"]; r.WorstClass != domain.ClassVerified || r.Gated {
		t.Fatalf("expected wf-fully-locked to be verified, got %+v", r)
	}
	if r := byName["wildcard-env"]; r.WorstClass != domain.ClassPaperLock || r.Findings[0].Defect != domain.DefectWildcardEnvironment {
		t.Fatalf("expected wildcard-env to be caught as wildcard-environment paper-lock, got %+v", r)
	}
	if r := byName["prot-branches-env"]; r.WorstClass != domain.ClassPaperLock || r.Findings[0].Defect != domain.DefectEmptyEnvironmentGate {
		t.Fatalf("expected prot-branches-env defeated by 0-review dev/* ruleset, got %+v", r)
	}
	if r := byName["human-reviewed-env"]; r.WorstClass != domain.ClassBroadTrust || r.Gated || r.WorstTier != domain.TierReviewedGate {
		t.Fatalf("expected human-reviewed-env to be non-gated advisory (TierReviewedGate), got %+v", r)
	}
	if r := byName["opaque-cel"]; r.WorstClass != domain.ClassUnverified {
		t.Fatalf("expected opaque-cel endsWith() to fail closed to ClassUnverified (never ClassVerified), got %+v", r)
	}
}

func TestEvaluate_UnverifiedOnlyReturnsExitCode2(t *testing.T) {
	snapshot := domain.GitHubSnapshot{
		Repos: map[string]domain.Evidence[domain.RepoGovernance]{
			"acme/app": domain.Unverified[domain.RepoGovernance]("HTTP 403: token lacks repo visibility"),
		},
	}
	ids := []domain.CloudIdentity{
		{
			Provider: domain.ProviderAzure,
			ID:       "azure:app/test",
			Name:     "test",
			Azure: &domain.AzureTrustSpec{
				Credentials: []domain.AzureFederatedCredential{
					{
						Name:      "main",
						Issuer:    domain.GitHubActionsIssuer,
						Subject:   strPtr("repo:acme/app:ref:refs/heads/main"),
						Audiences: []string{"api://AzureADTokenExchange"},
					},
				},
			},
		},
	}

	rep, err := Evaluate(ids, snapshot, Options{})
	if err != nil {
		t.Fatalf("Evaluate failed: %v", err)
	}
	if rep.ExitCode != 2 {
		t.Fatalf("expected ExitCode=2 when no gated findings exist but verification is incomplete, got %d", rep.ExitCode)
	}
}

func TestEvaluate_RefProtectedClaimPaperLock(t *testing.T) {
	snapshot := domain.GitHubSnapshot{
		Repos: map[string]domain.Evidence[domain.RepoGovernance]{
			"acme/app": domain.Verified(domain.RepoGovernance{
				Owner:               "acme",
				Name:                "app",
				FullName:            "acme/app",
				ID:                  5001,
				OwnerID:             98123,
				Private:             true,
				DefaultBranch:       "main",
				OIDCSubjectTemplate: domain.Verified(domain.OIDCSubjectCustomization{UseDefault: true}),
				Branches: map[string]domain.Evidence[domain.RefProtection]{
					"main": domain.Verified(domain.RefProtection{
						Protected:                true,
						RequiresPullRequest:      false,
						RequiredApprovingReviews: 0,
						BlocksDeletions:          true,
					}),
				},
			}),
		},
	}

	ids := []domain.CloudIdentity{
		{
			Provider: domain.ProviderGCP,
			ID:       "gcp:sa/deploy@prod.iam.gserviceaccount.com",
			Name:     "deploy",
			GCP: &domain.GCPWorkloadTrust{
				ProjectID:     "prod",
				ProjectNumber: "111",
				PoolID:        "pool",
				ProviderID:    "prov",
				IssuerURI:     domain.GitHubActionsIssuer,
				AttributeMap: map[string]string{
					"google.subject": "assertion.sub",
				},
				Condition: "assertion.repository == 'acme/app' && assertion.ref_protected == 'true'",
				Bindings: []domain.GCPIAMBinding{
					{
						Role:   "roles/iam.workloadIdentityUser",
						Member: "principalSet://iam.googleapis.com/projects/111/locations/global/workloadIdentityPools/pool/*",
					},
				},
			},
		},
	}

	rep, err := Evaluate(ids, snapshot, Options{})
	if err != nil {
		t.Fatalf("Evaluate failed: %v", err)
	}
	if rep.ExitCode != 1 || rep.Summary.PaperLockCount != 1 {
		t.Fatalf("expected ref_protected=='true' on 0-review branch to be caught as Paper Lock, got %+v", rep.Summary)
	}
}
