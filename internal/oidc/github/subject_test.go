package githuboidc

import (
	"testing"

	"github.com/alephnull-sh/paperlock/internal/domain"
)

func TestSynthesizeToken_DefaultVsCustomTemplateAndCrossRepoWorkflow(t *testing.T) {
	defaultRepo := &domain.RepoGovernance{
		Owner:   "acme",
		Name:    "payments",
		OwnerID: 98123,
		ID:      441902,
		OIDCSubjectTemplate: domain.Verified(domain.OIDCSubjectCustomization{
			UseDefault: true,
		}),
	}

	tok := SynthesizeToken(TokenParams{
		Owner:          "acme",
		OwnerID:        98123,
		Repo:           "sandbox-caller",
		RepoID:         777001,
		Ref:            "refs/heads/unreviewed-branch",
		JobWorkflowRef: "acme/central-workflows/.github/workflows/deploy.yml@refs/heads/main",
		RepoGov:        defaultRepo,
	})
	if tok.Subject != "repo:acme/sandbox-caller:ref:refs/heads/unreviewed-branch" {
		t.Fatalf("expected caller subject, got %q", tok.Subject)
	}
	if got, _ := tok.String("repository"); got != "acme/sandbox-caller" {
		t.Fatalf("expected caller repository claim, got %q", got)
	}
	if got, _ := tok.String("job_workflow_ref"); got != "acme/central-workflows/.github/workflows/deploy.yml@refs/heads/main" {
		t.Fatalf("expected cross-repo job_workflow_ref claim, got %q", got)
	}
	if _, hasEnv := tok.Claims["environment"]; hasEnv {
		t.Fatalf("expected environment claim to be absent when unset")
	}

	immTok := SynthesizeToken(TokenParams{
		Owner:   "acme",
		OwnerID: 98123,
		Repo:    "payments",
		RepoID:  441902,
		Ref:     "refs/heads/main",
		Mode:    SubjectModeForceImmutable,
		RepoGov: defaultRepo,
	})
	if immTok.Subject != "repo:acme@98123/payments@441902:ref:refs/heads/main" {
		t.Fatalf("unexpected forced immutable subject: %q", immTok.Subject)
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

func TestSynthesizeToken_CustomTemplateAndForceDefault(t *testing.T) {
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

	defTok := SynthesizeToken(TokenParams{
		Owner:   "acme",
		OwnerID: 98123,
		Repo:    "billing",
		RepoID:  55501,
		Mode:    SubjectModeForceDefault,
		OrgGov:  orgGov,
	})
	if defTok.Subject != "repo:acme/billing:ref:refs/heads/main" {
		t.Fatalf("expected SubjectModeForceDefault to ignore custom template, got %q", defTok.Subject)
	}
}

func TestParseWorkflowYAML_PerJobEnvironmentIsolation(t *testing.T) {
	raw := []byte(`
name: Release
on:
  pull_request_target:
    types: [opened, synchronize]
  workflow_dispatch:
permissions:
  contents: read
jobs:
  lint:
    runs-on: ubuntu-latest
    steps:
      - run: echo lint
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
	if !sig.GrantsIDTokenWrite || sig.HasUngatedIDToken || !sig.HasPullRequestTarget || !sig.HasWorkflowDispatch {
		t.Fatalf("expected GrantsIDTokenWrite=true and HasUngatedIDToken=false when OIDC job is isolated in production env: %+v", sig)
	}
	if len(sig.IDTokenEnvironments) != 1 || sig.IDTokenEnvironments[0] != "production" {
		t.Fatalf("unexpected IDTokenEnvironments: %+v", sig.IDTokenEnvironments)
	}
}
