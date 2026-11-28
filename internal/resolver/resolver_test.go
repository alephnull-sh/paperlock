package resolver

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/alephnull-sh/paperlock/internal/domain"
)

func strPtr(s string) *string { return &s }

func TestEvaluate_CrossPlaneMatrix(t *testing.T) {
	preCutover := time.Date(2025, 1, 10, 0, 0, 0, 0, time.UTC)
	postCutover := time.Date(2026, 8, 20, 0, 0, 0, 0, time.UTC)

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
						ValuesEditableBy: domain.EditableByOrgAndRepoActors, // Self-editable trap!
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
				CreatedAt:           preCutover,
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

			// 2. Properly gated CD environment: 0 manual env reviewers, BUT locked exclusively to PR-reviewed `main`!
			"acme/infra-branch-locked-env": domain.Verified(domain.RepoGovernance{
				Owner:               "acme",
				Name:                "infra-branch-locked-env",
				FullName:            "acme/infra-branch-locked-env",
				ID:                  1002,
				OwnerID:             98123,
				Private:             true,
				DefaultBranch:       "main",
				CreatedAt:           preCutover,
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

			// 3. Post-July 15, 2026 repo emitting immutable subjects (`acme@98123/payments@441902`).
			"acme/payments": domain.Verified(domain.RepoGovernance{
				Owner:               "acme",
				Name:                "payments",
				FullName:            "acme/payments",
				ID:                  441902,
				OwnerID:             98123,
				Private:             true,
				DefaultBranch:       "main",
				CreatedAt:           postCutover,
				OIDCSubjectTemplate: domain.Verified(domain.OIDCSubjectCustomization{UseDefault: true}),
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
				CreatedAt:           preCutover,
				OIDCSubjectTemplate: domain.Verified(domain.OIDCSubjectCustomization{UseDefault: true}),
				Workflows: domain.Verified([]domain.WorkflowSignal{
					{
						Path:                 ".github/workflows/release.yml",
						GrantsIDTokenWrite:   true,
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
				CreatedAt:           preCutover,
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
		// ID 1: AWS hollow `environment:prod` -> `paper-lock` (`empty-environment-gate`), Gated=true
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

		// ID 2: AWS `environment:prod` locked to reviewed `main` -> `verified` (`reviewed-gate`), Gated=false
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

		// ID 3: Read-only AWS Terraform plan role on `refs/heads/*` -> `broad-trust`, Gated=false (no false-positive fatigue!)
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

		// ID 4: Azure Entra FFIC July 2026 immutable subject drift + rogue `wfx-ci-persist` FIC!
		{
			Provider: domain.ProviderAzure,
			ID:       "azure:app/payments-deployer",
			Name:     "payments-deployer",
			Azure: &domain.AzureTrustSpec{
				ApplicationID: "app-payments",
				Credentials: []domain.AzureFederatedCredential{
					{
						Name:      "legacy-sub-drift",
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

		// ID 5: GCP WIF split-brain on public repo with `pull_request_target` -> `internet-reachable`!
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

		// ID 6: April 2026 GitHub OIDC Custom Property `deploy_tier=prod` editable by repo actors -> `paper-lock` (`self-editable-custom-property`)!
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

		// ID 7: Unverified classic branch protection -> `unverified` (never collapsed into `verified`!)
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

		// ID 8: Deleted mutable repo -> `paper-lock` (`deleted-mutable-target`)!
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

	// Verify 1: Hollow env is caught as Paper Lock with a concrete witness!
	r1 := byName["prod-hollow-env"]
	if r1.WorstClass != domain.ClassPaperLock || !r1.Gated || r1.Findings[0].Defect != domain.DefectEmptyEnvironmentGate {
		t.Fatalf("prod-hollow-env unexpected result: %+v", r1)
	}
	if r1.Findings[0].Witness == nil || r1.Findings[0].Witness.Subject != "repo:acme/infra-hollow-env:environment:prod" {
		t.Fatalf("expected concrete witness on prod-hollow-env, got %+v", r1.Findings[0].Witness)
	}

	// Verify 2: Branch-locked env passes cleanly (`verified`, zero false positive!).
	r2 := byName["prod-branch-locked"]
	if r2.WorstClass != domain.ClassVerified || r2.WorstTier != domain.TierReviewedGate || r2.Gated {
		t.Fatalf("prod-branch-locked should be verified reviewed-gate, got %+v", r2)
	}

	// Verify 3: Read-only plan role on refs/heads/* is `broad-trust` and NOT gated!
	r3 := byName["tf-plan-readonly"]
	if r3.WorstClass != domain.ClassBroadTrust || r3.Gated {
		t.Fatalf("tf-plan-readonly should be non-gated broad-trust, got %+v", r3)
	}

	// Verify 4: Payments deployer catches BOTH July 2026 immutable drift AND rogue `wfx` foreign org!
	r4 := byName["payments-deployer"]
	if r4.WorstClass != domain.ClassForeignTrust || !r4.Gated || len(r4.Findings) != 2 {
		t.Fatalf("payments-deployer unexpected result: %+v", r4)
	}
	if r4.Findings[0].Defect != domain.DefectImmutableSubjectDrift {
		t.Fatalf("expected first credential finding to be immutable-subject-drift, got %+v", r4.Findings[0])
	}
	if r4.Findings[1].Defect != domain.DefectForeignOrgTrust {
		t.Fatalf("expected second credential finding to be foreign-org-trust, got %+v", r4.Findings[1])
	}

	// Verify 5: GCP public repo pull_request_target caught as internet-reachable & gated!
	r5 := byName["ci-release"]
	if r5.WorstTier != domain.TierInternetReachable || !r5.Gated || r5.Findings[0].Defect != domain.DefectPublicPRTargetOIDC {
		t.Fatalf("ci-release unexpected result: %+v", r5)
	}

	// Verify 6: Self-editable April 2026 OIDC custom property caught as Paper Lock!
	r6 := byName["id-custom-prop-prod"]
	if r6.WorstClass != domain.ClassPaperLock || r6.Findings[0].Defect != domain.DefectSelfEditableCustomProp {
		t.Fatalf("id-custom-prop-prod unexpected result: %+v", r6)
	}

	// Verify 7: 403 branch protection stays strictly `unverified`!
	r7 := byName["legacy-ops"]
	if r7.WorstClass != domain.ClassUnverified || r7.WorstTier != domain.TierUnverified || r7.Gated {
		t.Fatalf("legacy-ops must be unverified and non-gated, got %+v", r7)
	}

	// Verify 8: Deleted mutable repo caught as critical Paper Lock!
	r8 := byName["decommissioned"]
	if r8.WorstClass != domain.ClassPaperLock || r8.Findings[0].Defect != domain.DefectDeletedMutableTarget || !r8.Gated {
		t.Fatalf("decommissioned unexpected result: %+v", r8)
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
	// GitHub sets `ref_protected: "true"` in OIDC JWTs whenever ANY branch rule
	// matches — even if that rule only blocks deletion and requires 0 reviews!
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
