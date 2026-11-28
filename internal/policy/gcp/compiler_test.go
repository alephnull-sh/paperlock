package gcppolicy

import (
	"testing"

	"github.com/alephnull-sh/paperlock/internal/domain"
)

func TestCompile_SplitBrainProviderAndBindingIntersection(t *testing.T) {
	spec := &domain.GCPWorkloadTrust{
		ProjectID:     "prod-42",
		ProjectNumber: "123456789012",
		PoolID:        "github-pool",
		ProviderID:    "github-prov",
		IssuerURI:     "https://token.actions.githubusercontent.com",
		AttributeMap: map[string]string{
			"google.subject":       "assertion.sub",
			"attribute.repository": "assertion.repository",
			"attribute.owner":      "assertion.repository_owner",
		},
		// Classic GCP trap: condition checks only repository_owner, while binding
		// checks only attribute.repository — leaving ALL branches & PRs open!
		Condition: "assertion.repository_owner == 'acme'",
		Bindings: []domain.GCPIAMBinding{
			{
				Role:   "roles/iam.workloadIdentityUser",
				Member: "principalSet://iam.googleapis.com/projects/123456789012/locations/global/workloadIdentityPools/github-pool/attribute.repository/acme/public-sdk",
			},
		},
	}

	rules, err := Compile(spec)
	if err != nil {
		t.Fatalf("Compile failed: %v", err)
	}
	if len(rules) != 1 {
		t.Fatalf("expected 1 rule, got %d", len(rules))
	}

	rule := rules[0]
	hints := rule.Hints()
	if len(hints.Selectors) != 1 {
		t.Fatalf("expected 1 selector, got %d", len(hints.Selectors))
	}
	sel := hints.Selectors[0]
	if sel.Repo != "acme/public-sdk" || !sel.IsBranchWildcard {
		t.Fatalf("expected Repo=acme/public-sdk with IsBranchWildcard=true, got %+v", sel)
	}

	defaultAud := hints.Audiences[0]

	// Unreviewed PR token on acme/public-sdk is ACCEPTED by GCP WIF!
	prBag := domain.NewClaimBag(
		domain.GitHubActionsIssuer,
		"repo:acme/public-sdk:pull_request",
		[]string{defaultAud},
		map[string]any{
			"repository":       "acme/public-sdk",
			"repository_owner": "acme",
			"event_name":       "pull_request",
		},
	)
	if ok, err := rule.Evaluate(prBag); err != nil || !ok {
		t.Fatalf("expected split-brain GCP WIF binding to accept PR token: ok=%v err=%v", ok, err)
	}

	// Sibling repo acme/other is REJECTED by the principalSet binding!
	otherRepoBag := domain.NewClaimBag(
		domain.GitHubActionsIssuer,
		"repo:acme/other:ref:refs/heads/main",
		[]string{defaultAud},
		map[string]any{
			"repository":       "acme/other",
			"repository_owner": "acme",
		},
	)
	if ok, _ := rule.Evaluate(otherRepoBag); ok {
		t.Fatalf("expected principalSet binding to reject acme/other")
	}
}

func TestCompile_MissingOptionalClaimEvaluatesFalseNotError(t *testing.T) {
	spec := &domain.GCPWorkloadTrust{
		ProjectNumber: "12345",
		PoolID:        "pool",
		ProviderID:    "prov",
		IssuerURI:     domain.GitHubActionsIssuer,
		AttributeMap: map[string]string{
			"google.subject": "assertion.sub",
		},
		Condition: "assertion.repository == 'acme/infra' && assertion.environment == 'prod'",
		Bindings: []domain.GCPIAMBinding{
			{
				Role:   "roles/iam.workloadIdentityUser",
				Member: "principalSet://iam.googleapis.com/projects/12345/locations/global/workloadIdentityPools/pool/*",
			},
		},
	}

	rules, err := Compile(spec)
	if err != nil || len(rules) != 1 {
		t.Fatalf("Compile failed: %v", err)
	}
	aud := rules[0].Hints().Audiences[0]

	// Token without `environment` claim should cleanly return false (not error!)
	noEnv := domain.NewClaimBag(
		domain.GitHubActionsIssuer,
		"repo:acme/infra:ref:refs/heads/main",
		[]string{aud},
		map[string]any{"repository": "acme/infra"},
	)
	ok, evalErr := rules[0].Evaluate(noEnv)
	if evalErr != nil || ok {
		t.Fatalf("expected ok=false err=nil when optional claim missing, got ok=%v err=%v", ok, evalErr)
	}

	withEnv := domain.NewClaimBag(
		domain.GitHubActionsIssuer,
		"repo:acme/infra:environment:prod",
		[]string{aud},
		map[string]any{"repository": "acme/infra", "environment": "prod"},
	)
	ok, evalErr = rules[0].Evaluate(withEnv)
	if evalErr != nil || !ok {
		t.Fatalf("expected ok=true err=nil when environment=prod, got ok=%v err=%v", ok, evalErr)
	}
}
