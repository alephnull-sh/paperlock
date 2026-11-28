package azurepolicy

import (
	"errors"
	"testing"

	"github.com/alephnull-sh/paperlock/internal/domain"
	"github.com/alephnull-sh/paperlock/internal/policy"
)

func strPtr(s string) *string { return &s }

func TestCompile_ClassicAndFlexibleFIC(t *testing.T) {
	spec := &domain.AzureTrustSpec{
		ApplicationID: "00000000-1111-2222-3333-444444444444",
		Credentials: []domain.AzureFederatedCredential{
			{
				Name:      "classic-prod",
				Issuer:    "https://token.actions.githubusercontent.com",
				Subject:   strPtr("repo:acme/payments:environment:prod"),
				Audiences: []string{DefaultAzureAudience},
			},
			{
				Name:      "flexible-branches",
				Issuer:    "https://token.actions.githubusercontent.com/",
				Audiences: []string{DefaultAzureAudience},
				ClaimsMatchingExpression: &domain.AzureClaimsMatchingExprSpec{
					LanguageVersion: 1,
					Value:           "(claims['repository_owner_id'] eq '98123') and (claims['sub'] matches 'repo:acme/payments:ref:refs/heads/*' or claims['sub'] eq 'repo:acme/payments:environment:staging')",
				},
			},
		},
	}

	rules, err := Compile(spec)
	if err != nil {
		t.Fatalf("Compile failed: %v", err)
	}
	if len(rules) != 2 {
		t.Fatalf("expected 2 rules, got %d", len(rules))
	}

	// Rule 0: Classic exact match
	classic := rules[0]
	prodBag := domain.NewClaimBag(domain.GitHubActionsIssuer, "repo:acme/payments:environment:prod", []string{DefaultAzureAudience}, nil)
	if ok, err := classic.Evaluate(prodBag); err != nil || !ok {
		t.Fatalf("expected classic FIC to accept exact subject: ok=%v err=%v", ok, err)
	}
	wrongAud := domain.NewClaimBag(domain.GitHubActionsIssuer, "repo:acme/payments:environment:prod", []string{"sts.amazonaws.com"}, nil)
	if ok, _ := classic.Evaluate(wrongAud); ok {
		t.Fatalf("expected classic FIC to reject wrong audience")
	}

	// Rule 1: Flexible FIC with DNF branch extraction
	flex := rules[1]
	if len(flex.Hints().Selectors) != 2 {
		t.Fatalf("expected 2 DNF selectors from FFIC 'or', got %d: %+v", len(flex.Hints().Selectors), flex.Hints().Selectors)
	}
	if !flex.Hints().Selectors[0].IsBranchWildcard || flex.Hints().Selectors[0].OwnerID != 98123 {
		t.Fatalf("unexpected first selector: %+v", flex.Hints().Selectors[0])
	}
	if flex.Hints().Selectors[1].Environment != "staging" || flex.Hints().Selectors[1].IsBranchWildcard {
		t.Fatalf("unexpected second selector: %+v", flex.Hints().Selectors[1])
	}

	featureBag := domain.NewClaimBag(
		domain.GitHubActionsIssuer,
		"repo:acme/payments:ref:refs/heads/feat/login",
		[]string{DefaultAzureAudience},
		map[string]any{"repository_owner_id": "98123"},
	)
	if ok, err := flex.Evaluate(featureBag); err != nil || !ok {
		t.Fatalf("expected FFIC matches wildcard to accept feature branch: ok=%v err=%v", ok, err)
	}

	spoofOwnerBag := domain.NewClaimBag(
		domain.GitHubActionsIssuer,
		"repo:acme/payments:ref:refs/heads/main",
		[]string{DefaultAzureAudience},
		map[string]any{"repository_owner_id": "66666"},
	)
	if ok, _ := flex.Evaluate(spoofOwnerBag); ok {
		t.Fatalf("expected FFIC to reject mismatched repository_owner_id")
	}
}

func TestCompile_UnsupportedLanguageVersionFailsClosedToUnverified(t *testing.T) {
	spec := &domain.AzureTrustSpec{
		Credentials: []domain.AzureFederatedCredential{
			{
				Name:      "future-ffic",
				Issuer:    domain.GitHubActionsIssuer,
				Audiences: []string{DefaultAzureAudience},
				ClaimsMatchingExpression: &domain.AzureClaimsMatchingExprSpec{
					LanguageVersion: 2,
					Value:           "claims['sub'] eq 'repo:acme/app:ref:refs/heads/main'",
				},
			},
		},
	}
	rules, err := Compile(spec)
	if err != nil || len(rules) != 1 {
		t.Fatalf("unexpected compile failure: %v", err)
	}
	bag := domain.NewClaimBag(domain.GitHubActionsIssuer, "repo:acme/app:ref:refs/heads/main", []string{DefaultAzureAudience}, nil)
	_, evalErr := rules[0].Evaluate(bag)
	var unsup *policy.UnsupportedExpressionError
	if !errors.As(evalErr, &unsup) {
		t.Fatalf("expected UnsupportedExpressionError for languageVersion 2, got %v", evalErr)
	}
}
