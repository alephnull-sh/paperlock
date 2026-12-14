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

func TestCompile_LogicalOrAndInListExpandMultipleDNFSelectors(t *testing.T) {
	spec := &domain.GCPWorkloadTrust{
		ProjectNumber: "12345",
		PoolID:        "pool",
		ProviderID:    "prov",
		IssuerURI:     domain.GitHubActionsIssuer,
		AttributeMap: map[string]string{
			"google.subject": "assertion.sub",
		},
		Condition: "(assertion.repository == 'rogue-org/backdoor' || assertion.repository == 'acme/locked') && assertion.environment in ['dev-open', 'prod-locked']",
		Bindings: []domain.GCPIAMBinding{
			{
				Role:   "roles/iam.workloadIdentityUser",
				Member: "principalSet://iam.googleapis.com/projects/12345/locations/global/workloadIdentityPools/pool/*",
			},
		},
	}

	rules, err := Compile(spec)
	if err != nil || len(rules) != 1 {
		t.Fatalf("Compile failed: err=%v len=%d", err, len(rules))
	}
	hints := rules[0].Hints()
	if hints.OpaqueConstraintReason != "" {
		t.Fatalf("expected clean DNF extraction with empty OpaqueConstraintReason, got %q", hints.OpaqueConstraintReason)
	}
	if len(hints.Selectors) != 4 {
		t.Fatalf("expected 4 DNF selectors (2 repos x 2 envs), got %d: %+v", len(hints.Selectors), hints.Selectors)
	}

	foundRogue := false
	foundDev := false
	for _, s := range hints.Selectors {
		if s.Repo == "rogue-org/backdoor" && s.Org == "rogue-org" {
			foundRogue = true
		}
		if s.Repo == "acme/locked" && s.Environment == "dev-open" {
			foundDev = true
		}
	}
	if !foundRogue || !foundDev {
		t.Fatalf("expected both rogue-org/backdoor and dev-open branches preserved, got %+v", hints.Selectors)
	}
}

func TestCompile_CompositeAttributeMappingTemplateAndOpaqueCEL(t *testing.T) {
	// Exact composite pattern used in integration/live-lab/gcp/main.tf:
	// attribute.repo_env = assertion.repository_id + ':' + assertion.environment
	spec := &domain.GCPWorkloadTrust{
		ProjectNumber: "123456789012",
		PoolID:        "paperlock-lab-pool",
		ProviderID:    "github-oidc",
		IssuerURI:     domain.GitHubActionsIssuer,
		AttributeMap: map[string]string{
			"google.subject":     "assertion.sub",
			"attribute.repo_env": "assertion.repository_id + ':' + assertion.environment",
		},
		Condition: "assertion.repository_owner == 'alephnull-sh'",
		Bindings: []domain.GCPIAMBinding{
			{
				Role:   "roles/iam.workloadIdentityUser",
				Member: "principalSet://iam.googleapis.com/projects/123456789012/locations/global/workloadIdentityPools/paperlock-lab-pool/attribute.repo_env/1475197463:live-lab",
			},
		},
	}

	rules, err := Compile(spec)
	if err != nil || len(rules) != 1 {
		t.Fatalf("Compile failed: %v", err)
	}
	hints := rules[0].Hints()
	if hints.OpaqueConstraintReason != "" {
		t.Fatalf("expected composite attribute.repo_env to decompose cleanly, got opaque=%q", hints.OpaqueConstraintReason)
	}
	if len(hints.Selectors) != 1 || hints.Selectors[0].RepoID != 1475197463 || hints.Selectors[0].Environment != "live-lab" {
		t.Fatalf("unexpected decomposed selector: %+v", hints.Selectors)
	}

	// Opaque CEL (`endsWith` / regex alternation) MUST populate OpaqueConstraintReason!
	opaqueSpec := &domain.GCPWorkloadTrust{
		ProjectNumber: "12345",
		PoolID:        "pool",
		ProviderID:    "prov",
		IssuerURI:     domain.GitHubActionsIssuer,
		AttributeMap:  map[string]string{"google.subject": "assertion.sub"},
		Condition:     "assertion.repository == 'acme/infra' && assertion.sub.endsWith(':environment:prod')",
		Bindings: []domain.GCPIAMBinding{
			{
				Role:   "roles/iam.workloadIdentityUser",
				Member: "principalSet://iam.googleapis.com/projects/12345/locations/global/workloadIdentityPools/pool/*",
			},
		},
	}
	oRules, err := Compile(opaqueSpec)
	if err != nil || len(oRules) != 1 {
		t.Fatalf("Compile opaqueSpec failed: %v", err)
	}
	if oRules[0].Hints().OpaqueConstraintReason == "" {
		t.Fatalf("expected OpaqueConstraintReason to be populated for CEL endsWith()")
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
