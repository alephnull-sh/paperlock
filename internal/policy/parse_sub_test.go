package policy

import "testing"

func TestParseGitHubSubjectPattern(t *testing.T) {
	t.Parallel()

	t.Run("environment_wildcard_has_specific_gate_intent", func(t *testing.T) {
		sel := ParseGitHubSubjectPattern("repo:acme/infra:environment:prod*", true)
		if sel.Repo != "acme/infra" || sel.Environment != "prod*" || !sel.IsEnvWildcard {
			t.Fatalf("unexpected selector for environment wildcard: %+v", sel)
		}
		if !sel.HasSpecificGateIntent() {
			t.Fatalf("expected HasSpecificGateIntent() == true for environment:prod*")
		}
	})

	t.Run("unanchored_repo_prefix_detected", func(t *testing.T) {
		sel := ParseGitHubSubjectPattern("repo:acme/app*", true)
		if !sel.IsUnanchoredRepoPrefix || !sel.IsBranchWildcard || sel.Org != "acme" {
			t.Fatalf("expected unanchored repo prefix + branch wildcard, got %+v", sel)
		}
	})

	t.Run("immutable_entity_pins_extracted", func(t *testing.T) {
		sel := ParseGitHubSubjectPattern("repo:acme@9001/infra@9002:ref:refs/heads/main", false)
		if sel.Org != "acme" || sel.Repo != "acme/infra" || sel.OwnerID != 9001 || sel.RepoID != 9002 || !sel.HasImmutableIDPin {
			t.Fatalf("expected immutable ID pins, got %+v", sel)
		}
		if sel.ExpectsImmutableSub == nil || !*sel.ExpectsImmutableSub {
			t.Fatalf("expected ExpectsImmutableSub=true")
		}
	})

	t.Run("job_workflow_ref_keeps_caller_separate", func(t *testing.T) {
		sel := ParseGitHubSubjectPattern("job_workflow_ref:acme/shared/.github/workflows/deploy.yml@refs/heads/main", false)
		if sel.WorkflowRef != "acme/shared/.github/workflows/deploy.yml@refs/heads/main" {
			t.Fatalf("unexpected WorkflowRef: %+v", sel)
		}
		if sel.Repo != "" || sel.Org != "" || sel.IsOpenSubject {
			t.Fatalf("expected caller repo/org to remain unconstrained without marking IsOpenSubject, got %+v", sel)
		}
		if !sel.HasSpecificGateIntent() {
			t.Fatalf("expected HasSpecificGateIntent() == true for WorkflowRef")
		}
	})

	t.Run("custom_key_value_subject_with_custom_property", func(t *testing.T) {
		sel := ParseGitHubSubjectPattern("repository_owner:acme:deploy_tier:prod:environment:production", false)
		if sel.Org != "acme" || sel.Environment != "production" || sel.CustomProperties["deploy_tier"] != "prod" {
			t.Fatalf("unexpected custom key-value selector: %+v", sel)
		}
	})
}

func TestMatchGlobBoundedNonBacktracking(t *testing.T) {
	t.Parallel()
	// Adversarial pathological backtracking pattern against a non-matching suffix.
	pat := "*a*a*a*a*a*a*a*a*a*a*a*a*b"
	val := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaac"
	if MatchGlob(pat, val, false) {
		t.Fatalf("expected non-matching glob to return false")
	}
	if !MatchGlob("repo:ACME/Infra:Environment:Prod*", "repo:acme/infra:environment:production", true) {
		t.Fatalf("expected case-insensitive glob match")
	}
}
