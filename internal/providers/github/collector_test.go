package githubprovider

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/alephnull-sh/paperlock/internal/resolver"
)

func TestCollect_RulesetBypassVerificationProtectedBranchesAndRepoID(t *testing.T) {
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
			_, _ = w.Write([]byte(`{"login":"acme","id":98123,"total_private_repos":12}`))
		case "/orgs/acme/actions/oidc/customization/sub":
			_, _ = w.Write([]byte(`{"use_default":true}`))
		case "/orgs/acme/properties/schema":
			_, _ = w.Write([]byte(`[{"property_name":"deploy_tier","value_type":"single_select","values_editable_by":"org_actors"}]`))

		// Repository resolved strictly by numeric ID (`GET /repositories/101`)!
		case "/repositories/101":
			_, _ = w.Write([]byte(`{"id":101,"full_name":"acme/modern","owner":{"login":"acme"}}`))

		// Repo 1: `acme/modern` protected by stacked Rulesets:
		// Ruleset 77 has explicit `"bypass_actors": []` and 2 required reviews;
		// Ruleset 78 has Maintain bypass for deletion-blocking — must NOT smear bypass onto Ruleset 77!
		case "/repos/acme/modern":
			_, _ = w.Write([]byte(`{"id":101,"name":"modern","full_name":"acme/modern","private":true,"default_branch":"main","created_at":"2026-08-01T00:00:00Z","owner":{"login":"acme","id":98123}}`))
		case "/repos/acme/modern/actions/oidc/customization/sub":
			_, _ = w.Write([]byte(`{"use_default":true}`))
		case "/repos/acme/modern/properties/values":
			_, _ = w.Write([]byte(`[{"property_name":"deploy_tier","value":"prod"}]`))
		case "/repos/acme/modern/environments":
			_, _ = w.Write([]byte(`{"environments":[{"name":"prod","protection_rules":[{"type":"required_reviewers","prevent_self_review":true,"reviewers":[{}]}],"deployment_branch_policy":{"protected_branches":false,"custom_branch_policies":true}}]}`))
		case "/repos/acme/modern/environments/prod/deployment-branch-policies":
			_, _ = w.Write([]byte(`{"branch_policies":[{"name":"main","type":"branch"}]}`))
		case "/repos/acme/modern/rulesets":
			_, _ = w.Write([]byte(`[{"id":77,"name":"main-pr","target":"branch","enforcement":"active"},{"id":78,"name":"hygiene","target":"branch","enforcement":"active"}]`))
		case "/repos/acme/modern/rulesets/77":
			_, _ = w.Write([]byte(`{"id":77,"target":"branch","enforcement":"active","bypass_actors":[],"conditions":{"ref_name":{"include":["~DEFAULT_BRANCH"]}},"rules":[{"type":"pull_request","parameters":{"required_approving_review_count":2,"dismiss_stale_reviews_on_push":true}}]}`))
		case "/repos/acme/modern/rulesets/78":
			_, _ = w.Write([]byte(`{"id":78,"target":"branch","enforcement":"active","bypass_actors":[{"actor_id":2,"actor_type":"RepositoryRole","bypass_mode":"always"}],"conditions":{"ref_name":{"include":["~ALL"]}},"rules":[{"type":"deletion"}]}`))
		case "/repos/acme/modern/rules/branches/main":
			_, _ = w.Write([]byte(`[{"type":"pull_request","ruleset_id":77,"parameters":{"required_approving_review_count":2,"dismiss_stale_reviews_on_push":true}},{"type":"deletion","ruleset_id":78}]`))
		case "/repos/acme/modern/branches/main/protection":
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"message":"Resource not accessible by integration"}`))

		// Repo 2: `acme/metadata-only` returns ruleset WITHOUT `bypass_actors` (Metadata:read-only token) -> MUST be StateUnverified, NEVER Verified!
		case "/repos/acme/metadata-only":
			_, _ = w.Write([]byte(`{"id":105,"name":"metadata-only","full_name":"acme/metadata-only","private":true,"default_branch":"main","created_at":"2025-05-01T00:00:00Z","owner":{"login":"acme","id":98123}}`))
		case "/repos/acme/metadata-only/actions/oidc/customization/sub":
			_, _ = w.Write([]byte(`{"use_default":true}`))
		case "/repos/acme/metadata-only/properties/values":
			_, _ = w.Write([]byte(`[]`))
		case "/repos/acme/metadata-only/environments":
			_, _ = w.Write([]byte(`{"environments":[]}`))
		case "/repos/acme/metadata-only/rulesets":
			_, _ = w.Write([]byte(`[{"id":88,"name":"no-admin-perm","target":"branch","enforcement":"active"}]`))
		case "/repos/acme/metadata-only/rulesets/88":
			// Notice `bypass_actors` key is omitted, exactly as GitHub responds without Administration:read!
			_, _ = w.Write([]byte(`{"id":88,"target":"branch","enforcement":"active","conditions":{"ref_name":{"include":["~DEFAULT_BRANCH"]}},"rules":[{"type":"pull_request","parameters":{"required_approving_review_count":1}}]}`))
		case "/repos/acme/metadata-only/rules/branches/main":
			_, _ = w.Write([]byte(`[{"type":"pull_request","ruleset_id":88,"parameters":{"required_approving_review_count":1}}]`))
		case "/repos/acme/metadata-only/branches/main/protection":
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"message":"Resource not accessible by integration"}`))

		// Repo 3: `acme/team-bypass-and-prot-env` has Team `pull_request` bypass AND `protected_branches` env with a 0-review `dev` protected branch!
		case "/repos/acme/team-bypass":
			_, _ = w.Write([]byte(`{"id":106,"name":"team-bypass","full_name":"acme/team-bypass","private":true,"default_branch":"main","created_at":"2025-05-01T00:00:00Z","owner":{"login":"acme","id":98123}}`))
		case "/repos/acme/team-bypass/actions/oidc/customization/sub":
			_, _ = w.Write([]byte(`{"use_default":true}`))
		case "/repos/acme/team-bypass/properties/values":
			_, _ = w.Write([]byte(`[]`))
		case "/repos/acme/team-bypass/environments":
			_, _ = w.Write([]byte(`{"environments":[{"name":"prod","protection_rules":[],"deployment_branch_policy":{"protected_branches":true,"custom_branch_policies":false}}]}`))
		case "/repos/acme/team-bypass/branches":
			if r.URL.Query().Get("protected") == "true" {
				_, _ = w.Write([]byte(`[{"name":"main"},{"name":"dev"}]`))
				return
			}
			_, _ = w.Write([]byte(`[]`))
		case "/repos/acme/team-bypass/rulesets":
			_, _ = w.Write([]byte(`[{"id":91,"name":"team-pr-bypass","target":"branch","enforcement":"active"}]`))
		case "/repos/acme/team-bypass/rulesets/91":
			_, _ = w.Write([]byte(`{"id":91,"target":"branch","enforcement":"active","bypass_actors":[{"actor_id":500,"actor_type":"Team","bypass_mode":"pull_request"}],"conditions":{"ref_name":{"include":["~DEFAULT_BRANCH"]}},"rules":[{"type":"pull_request","parameters":{"required_approving_review_count":1}}]}`))
		case "/repos/acme/team-bypass/rules/branches/main":
			_, _ = w.Write([]byte(`[{"type":"pull_request","ruleset_id":91,"parameters":{"required_approving_review_count":1}}]`))
		case "/repos/acme/team-bypass/branches/main/protection":
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"message":"Branch not protected"}`))
		case "/repos/acme/team-bypass/rules/branches/dev":
			_, _ = w.Write([]byte(`[]`))
		case "/repos/acme/team-bypass/branches/dev/protection":
			// Classic protection with 1 review BUT allow_force_pushes=true!
			_, _ = w.Write([]byte(`{"required_pull_request_reviews":{"required_approving_review_count":1},"allow_force_pushes":{"enabled":true}}`))

		// Repo 4: `acme/unprotected` has 0 rulesets and classic returns 404 "Branch not protected" -> Verified unprotected!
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

		// Repo 5: `acme/deleted` returns 404 while org has `total_private_repos` -> Confirmed StateMissing!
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
	plan.AddRepoID(101) // Resolves `acme/modern` via GET /repositories/101!
	plan.AddRepo("acme/metadata-only")
	plan.AddRepo("acme/team-bypass")
	plan.AddRepo("acme/unprotected")
	plan.AddRepo("acme/deleted")

	snap, err := col.Collect(context.Background(), plan, false)
	if err != nil {
		t.Fatalf("Collect failed: %v", err)
	}

	// Check 1: acme/modern resolved via numeric RepoID=101 and stacked ruleset 77 verified without bypass smearing from 78!
	modEv, ok := snap.LookupRepo("acme/modern")
	if !ok || !modEv.IsVerified() {
		t.Fatalf("expected acme/modern resolved from RepoID 101, got %+v", modEv)
	}
	mainEv := modEv.Value.Branches["main"]
	if !mainEv.IsVerified() || !mainEv.Value.EnforcesIndependentReview() || mainEv.Source != "rulesets" {
		t.Fatalf("expected acme/modern main proved via ruleset 77 despite hygiene ruleset 78 bypass, got %+v", mainEv)
	}

	// Check 2: Omitted `bypass_actors` MUST fail closed to StateUnverified!
	metaOnlyEv, _ := snap.LookupRepo("acme/metadata-only")
	if !metaOnlyEv.Value.Branches["main"].IsUnverified() {
		t.Fatalf("expected omitted bypass_actors on ruleset 88 to fail closed to StateUnverified, got %+v", metaOnlyEv.Value.Branches["main"])
	}

	// Check 3: Team `pull_request` bypass AND classic `allow_force_pushes: true` on enumerated protected branch `dev` BOTH fail EnforcesIndependentReview!
	tbEv, _ := snap.LookupRepo("acme/team-bypass")
	if tbEv.Value.Branches["main"].Value.EnforcesIndependentReview() {
		t.Fatalf("expected Team pull_request bypass on ruleset 91 to fail EnforcesIndependentReview: %+v", tbEv.Value.Branches["main"])
	}
	devEv, hasDev := tbEv.Value.Branches["dev"]
	if !hasDev || !devEv.IsVerified() || devEv.Value.EnforcesIndependentReview() || !devEv.Value.AllowsForcePushes {
		t.Fatalf("expected protected branch 'dev' to be enumerated and fail due to allow_force_pushes=true: %+v", devEv)
	}

	// Check 4: acme/unprotected confirmed unprotected + parsed workflow!
	unpEv, _ := snap.LookupRepo("acme/unprotected")
	if !unpEv.IsVerified() || !unpEv.Value.Branches["main"].IsVerified() || unpEv.Value.Branches["main"].Value.Protected {
		t.Fatalf("expected acme/unprotected main confirmed Protected=false, got %+v", unpEv.Value.Branches["main"])
	}

	// Check 5: acme/deleted positively confirmed StateMissing!
	delEv, _ := snap.LookupRepo("acme/deleted")
	if !delEv.IsMissing() {
		t.Fatalf("expected acme/deleted to be StateMissing, got %+v", delEv)
	}
}
