package githuboidc

import (
	"testing"
	"time"

	"github.com/alephnull-sh/paperlock/internal/domain"
)

func TestSynthesizeToken_LegacyVsJuly2026Immutable(t *testing.T) {
	preCutover := &domain.RepoGovernance{
		Owner:     "acme",
		Name:      "payments",
		OwnerID:   98123,
		ID:        441902,
		CreatedAt: time.Date(2025, 3, 10, 0, 0, 0, 0, time.UTC),
	}
	postCutover := &domain.RepoGovernance{
		Owner:     "acme",
		Name:      "payments",
		OwnerID:   98123,
		ID:        441902,
		CreatedAt: time.Date(2026, 8, 1, 12, 0, 0, 0, time.UTC),
	}

	legacyTok := SynthesizeToken(TokenParams{
		Owner:   "acme",
		OwnerID: 98123,
		Repo:    "payments",
		RepoID:  441902,
		Ref:     "refs/heads/main",
		RepoGov: preCutover,
	})
	if legacyTok.Subject != "repo:acme/payments:ref:refs/heads/main" {
		t.Fatalf("unexpected legacy subject: %q", legacyTok.Subject)
	}
	if _, hasEnv := legacyTok.Claims["environment"]; hasEnv {
		t.Fatalf("expected environment claim to be absent when unset")
	}

	immTok := SynthesizeToken(TokenParams{
		Owner:   "acme",
		OwnerID: 98123,
		Repo:    "payments",
		RepoID:  441902,
		Ref:     "refs/heads/main",
		RepoGov: postCutover,
	})
	if immTok.Subject != "repo:acme@98123/payments@441902:ref:refs/heads/main" {
		t.Fatalf("unexpected post-July-2026 immutable subject: %q", immTok.Subject)
	}
}

func TestSynthesizeToken_EnvironmentOverridesRefInSubject(t *testing.T) {
	tok := SynthesizeToken(TokenParams{
		Owner:       "acme",
		OwnerID:     10,
		Repo:        "infra",
		RepoID:      20,
		Ref:         "refs/heads/attacker-feature",
		Environment: "prod",
	})
	if tok.Subject != "repo:acme/infra:environment:prod" {
		t.Fatalf("expected environment subject, got %q", tok.Subject)
	}
	if got, _ := tok.String("ref"); got != "refs/heads/attacker-feature" {
		t.Fatalf("expected underlying branch ref to remain on JWT body, got %q", got)
	}
}

func TestSynthesizeToken_CustomTemplateAndProperties(t *testing.T) {
	orgGov := &domain.OrgGovernance{
		Login: "acme",
		OIDCSubjectTemplate: domain.Verified(domain.OIDCSubjectCustomization{
			UseDefault:       false,
			IncludeClaimKeys: []string{"repository_owner_id", "repository_id", "deploy_tier"},
		}),
	}
	tok := SynthesizeToken(TokenParams{
		Owner:   "acme",
		OwnerID: 98123,
		Repo:    "billing",
		RepoID:  55501,
		CustomProperties: map[string]string{
			"deploy_tier": "prod",
			"sub":         "attempt-to-shadow",
		},
		OrgGov: orgGov,
	})
	want := "repository_owner_id:98123:repository_id:55501:deploy_tier:prod"
	if tok.Subject != want {
		t.Fatalf("got custom subject %q, want %q", tok.Subject, want)
	}
	if got, _ := tok.String("deploy_tier"); got != "prod" {
		t.Fatalf("expected custom property claim deploy_tier=prod, got %q", got)
	}
	if tok.Subject == "attempt-to-shadow" {
		t.Fatalf("custom property must never shadow reserved sub claim")
	}
}

func TestParseWorkflowYAML(t *testing.T) {
	raw := []byte(`
name: Release
on:
  pull_request_target:
    types: [opened, synchronize]
  workflow_dispatch:
permissions:
  contents: read
jobs:
  publish:
    runs-on: ubuntu-latest
    permissions:
      id-token: write
    environment:
      name: production
    steps:
      - run: echo ok
`)
	sig, err := ParseWorkflowYAML(".github/workflows/release.yml", raw)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !sig.GrantsIDTokenWrite || !sig.HasPullRequestTarget || !sig.HasWorkflowDispatch {
		t.Fatalf("unexpected workflow signal flags: %+v", sig)
	}
	if len(sig.ReferencedEnvironments) != 1 || sig.ReferencedEnvironments[0] != "production" {
		t.Fatalf("unexpected environments: %+v", sig.ReferencedEnvironments)
	}
}
