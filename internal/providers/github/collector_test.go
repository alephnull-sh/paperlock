package githubprovider

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/alephnull-sh/paperlock/internal/domain"
	"github.com/alephnull-sh/paperlock/internal/resolver"
)

func TestCollect_TokenSmartRulesetsAndEvidenceBoundaries(t *testing.T) {
	wfYAML := base64.StdEncoding.EncodeToString([]byte(`
on: pull_request_target
permissions:
  id-token: write
jobs:
  pub:
    runs-on: ubuntu-latest
    steps:
      - run: echo hi
`))

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/user":
			_, _ = w.Write([]byte(`{"login":"auditor"}`))
		case "/users/acme":
			_, _ = w.Write([]byte(`{"login":"acme","id":98123,"type":"Organization"}`))
		case "/orgs/acme":
			// Includes total_private_repos -> confirms org private-repo visibility!
			_, _ = w.Write([]byte(`{"login":"acme","id":98123,"total_private_repos":12}`))
		case "/orgs/acme/actions/oidc/customization/sub":
			_, _ = w.Write([]byte(`{"use_default":true}`))
		case "/orgs/acme/properties/schema":
			_, _ = w.Write([]byte(`[{"property_name":"deploy_tier","value_type":"single_select","values_editable_by":"org_actors"}]`))

		// Repo 1: `acme/modern` protected by Ruleset, classic protection returns 403 -> still Verified!
		case "/repos/acme/modern":
			_, _ = w.Write([]byte(`{"id":101,"name":"modern","full_name":"acme/modern","private":true,"default_branch":"main","created_at":"2026-08-01T00:00:00Z","owner":{"login":"acme","id":98123}}`))
		case "/repos/acme/modern/actions/oidc/customization/sub":
			_, _ = w.Write([]byte(`{"use_default":true}`))
		case "/repos/acme/modern/properties/values":
			_, _ = w.Write([]byte(`[{"property_name":"deploy_tier","value":"prod"}]`))
		case "/repos/acme/modern/environments":
			_, _ = w.Write([]byte(`{"environments":[{"name":"prod","protection_rules":[{"type":"required_reviewers","prevent_self_review":true,"reviewers":[{}]}],"deployment_branch_policy":{"ProtectedBranches":false,"custom_branch_policies":true}}]}`))
		case "/repos/acme/modern/environments/prod/deployment-branch-policies":
			_, _ = w.Write([]byte(`{"branch_policies":[{"name":"main","type":"branch"}]}`))
		case "/repos/acme/modern/rulesets":
			_, _ = w.Write([]byte(`[{"id":77,"name":"main-pr","target":"branch","enforcement":"active"}]`))
		case "/repos/acme/modern/rulesets/77":
			_, _ = w.Write([]byte(`{"id":77,"target":"branch","enforcement":"active","conditions":{"ref_name":{"include":["~DEFAULT_BRANCH"]}},"rules":[{"type":"pull_request","parameters":{"required_approving_review_count":2}}]}`))
		case "/repos/acme/modern/rules/branches/main":
			_, _ = w.Write([]byte(`[{"type":"pull_request","ruleset_id":77,"parameters":{"required_approving_review_count":2}}]`))
		case "/repos/acme/modern/branches/main/protection":
			// Even with 403 on classic protection, Rulesets already proved independent review!
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"message":"Resource not accessible by integration"}`))

		// Repo 2: `acme/unprotected` has 0 rulesets and classic returns 404 "Branch not protected" -> Verified unprotected!
		case "/repos/acme/unprotected":
			_, _ = w.Write([]byte(`{"id":102,"name":"unprotected","full_name":"acme/unprotected","private":false,"default_branch":"main","created_at":"2024-05-01T00:00:00Z","owner":{"login":"acme","id":98123}}`))
		case "/repos/acme/unprotected/actions/oidc/customization/sub":
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"message":"Not Found"}`))
		case "/repos/acme/unprotected/properties/values":
			_, _ = w.Write([]byte(`[]`))
		case "/repos/acme/unprotected/environments":
			_, _ = w.Write([]byte(`{"environments":[]}`))
		case "/repos/acme/unprotected/rulesets":
			_, _ = w.Write([]byte(`[]`))
		case "/repos/acme/unprotected/rules/branches/main":
			_, _ = w.Write([]byte(`[]`))
		case "/repos/acme/unprotected/branches/main/protection":
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"message":"Branch not protected"}`))
		case "/repos/acme/unprotected/contents/.github/workflows":
			_, _ = w.Write([]byte(`[{"name":"pr.yml","path":".github/workflows/pr.yml","type":"file"}]`))
		case "/repos/acme/unprotected/contents/.github/workflows/pr.yml":
			_, _ = fmt.Fprintf(w, `{"encoding":"base64","content":%q}`, wfYAML)

		// Repo 3: `acme/opaque` has 0 rulesets and classic returns 403 -> Unverified!
		case "/repos/acme/opaque":
			_, _ = w.Write([]byte(`{"id":103,"name":"opaque","full_name":"acme/opaque","private":true,"default_branch":"main","created_at":"2024-05-01T00:00:00Z","owner":{"login":"acme","id":98123}}`))
		case "/repos/acme/opaque/actions/oidc/customization/sub":
			_, _ = w.Write([]byte(`{"use_default":true}`))
		case "/repos/acme/opaque/properties/values":
			_, _ = w.Write([]byte(`[]`))
		case "/repos/acme/opaque/environments":
			_, _ = w.Write([]byte(`{"environments":[]}`))
		case "/repos/acme/opaque/rulesets":
			_, _ = w.Write([]byte(`[]`))
		case "/repos/acme/opaque/rules/branches/main":
			_, _ = w.Write([]byte(`[]`))
		case "/repos/acme/opaque/branches/main/protection":
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"message":"Resource not accessible by integration"}`))

		// Repo 4: `acme/deleted` returns 404 while org has `total_private_repos` -> Confirmed StateMissing!
		case "/repos/acme/deleted":
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"message":"Not Found"}`))

		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"message":"Not Found"}`))
		}
	}))
	defer srv.Close()

	col := NewCollector(Config{
		Token:   "ghs_testtoken",
		BaseURL: srv.URL,
	})

	plan := resolver.NewGitHubTargetPlan()
	plan.AddRepo("acme/modern")
	plan.AddRepo("acme/unprotected")
	plan.AddRepo("acme/opaque")
	plan.AddRepo("acme/deleted")

	snap, err := col.Collect(context.Background(), plan, false)
	if err != nil {
		t.Fatalf("Collect failed: %v", err)
	}

	// Check 1: acme/modern proved via Rulesets without Administration:read!
	modEv, _ := snap.LookupRepo("acme/modern")
	if !modEv.IsVerified() {
		t.Fatalf("expected acme/modern verified, got %+v", modEv)
	}
	mainEv := modEv.Value.Branches["main"]
	if !mainEv.IsVerified() || !mainEv.Value.EnforcesIndependentReview() || mainEv.Source != "rulesets" {
		t.Fatalf("expected acme/modern main proved via rulesets, got %+v", mainEv)
	}
	prodEv := modEv.Value.Environments["prod"]
	if !prodEv.IsVerified() || prodEv.Value.BranchPolicyMode != domain.EnvBranchPolicyCustomPatterns {
		t.Fatalf("unexpected prod env on acme/modern: %+v", prodEv)
	}

	// Check 2: acme/unprotected confirmed unprotected ("Branch not protected") + parsed workflow!
	unpEv, _ := snap.LookupRepo("acme/unprotected")
	if !unpEv.IsVerified() || !unpEv.Value.Branches["main"].IsVerified() || unpEv.Value.Branches["main"].Value.Protected {
		t.Fatalf("expected acme/unprotected main confirmed Protected=false, got %+v", unpEv.Value.Branches["main"])
	}
	if len(unpEv.Value.Workflows.Value) != 1 || !unpEv.Value.Workflows.Value[0].HasPullRequestTarget {
		t.Fatalf("expected workflow signal on public repo, got %+v", unpEv.Value.Workflows)
	}

	// Check 3: acme/opaque classic 403 preserved as StateUnverified!
	opqEv, _ := snap.LookupRepo("acme/opaque")
	if !opqEv.Value.Branches["main"].IsUnverified() {
		t.Fatalf("expected acme/opaque main to be StateUnverified, got %+v", opqEv.Value.Branches["main"])
	}

	// Check 4: acme/deleted positively confirmed StateMissing!
	delEv, _ := snap.LookupRepo("acme/deleted")
	if !delEv.IsMissing() {
		t.Fatalf("expected acme/deleted to be StateMissing, got %+v", delEv)
	}
}
