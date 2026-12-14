package gcpprovider

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/alephnull-sh/paperlock/internal/domain"
	"golang.org/x/oauth2"
)

func TestCollect_CrossProjectWIFPoolAndServiceAccountPrivileges(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		// Central WIF pool host project: `auth-hub` (projectNumber 111111)
		case "/v1/projects/auth-hub":
			_, _ = w.Write([]byte(`{"projectId":"auth-hub","projectNumber":"111111"}`))
		case "/v1/projects/auth-hub/locations/global/workloadIdentityPools":
			_, _ = w.Write([]byte(`{"workloadIdentityPools":[{"name":"projects/111111/locations/global/workloadIdentityPools/central-gh","state":"ACTIVE"}]}`))
		case "/v1/projects/111111/locations/global/workloadIdentityPools/central-gh/providers":
			_, _ = w.Write([]byte(`{"workloadIdentityPoolProviders":[{"name":"projects/111111/locations/global/workloadIdentityPools/central-gh/providers/gh-prov","state":"ACTIVE","attributeMapping":{"google.subject":"assertion.sub","attribute.repository":"assertion.repository"},"attributeCondition":"assertion.repository_owner == 'acme'","oidc":{"issuerUri":"https://token.actions.githubusercontent.com"}}]}`))
		case "/v1/projects/auth-hub/serviceAccounts":
			_, _ = w.Write([]byte(`{"accounts":[]}`))
		case "/v1/projects/auth-hub:getIamPolicy":
			_, _ = w.Write([]byte(`{"bindings":[]}`))

		// Workload project: `prod-42` (0 local pools, SA trusts `auth-hub`'s pool 111111 and holds roles/owner!)
		case "/v1/projects/prod-42":
			_, _ = w.Write([]byte(`{"projectId":"prod-42","projectNumber":"222222"}`))
		case "/v1/projects/prod-42/locations/global/workloadIdentityPools":
			_, _ = w.Write([]byte(`{"workloadIdentityPools":[]}`))
		case "/v1/projects/prod-42/serviceAccounts":
			_, _ = w.Write([]byte(`{"accounts":[{"name":"projects/prod-42/serviceAccounts/ci-release@prod-42.iam.gserviceaccount.com","email":"ci-release@prod-42.iam.gserviceaccount.com"}]}`))
		case "/v1/projects/prod-42/serviceAccounts/ci-release@prod-42.iam.gserviceaccount.com:getIamPolicy":
			_, _ = w.Write([]byte(`{"bindings":[{"role":"roles/iam.workloadIdentityUser","members":["principalSet://iam.googleapis.com/projects/111111/locations/global/workloadIdentityPools/central-gh/attribute.repository/acme/public-sdk"]}]}`))
		case "/v1/projects/prod-42:getIamPolicy":
			_, _ = w.Write([]byte(`{"bindings":[{"role":"roles/owner","members":["serviceAccount:ci-release@prod-42.iam.gserviceaccount.com"]}]}`))

		// Restricted project: `opaque-proj` returns 403 on projects:getIamPolicy -> MUST emit unverified identity, NEVER swallow!
		case "/v1/projects/opaque-proj":
			_, _ = w.Write([]byte(`{"projectId":"opaque-proj","projectNumber":"333333"}`))
		case "/v1/projects/opaque-proj/locations/global/workloadIdentityPools":
			_, _ = w.Write([]byte(`{"workloadIdentityPools":[]}`))
		case "/v1/projects/opaque-proj/serviceAccounts":
			_, _ = w.Write([]byte(`{"accounts":[]}`))
		case "/v1/projects/opaque-proj:getIamPolicy":
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"error":{"message":"Permission resourcemanager.projects.getIamPolicy denied"}}`))

		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	col, err := NewCollector(context.Background(), Config{
		Projects:    []string{"auth-hub", "prod-42", "opaque-proj"},
		TokenSource: oauth2.StaticTokenSource(&oauth2.Token{AccessToken: "test-gcp-token"}),
		IAMBaseURL:  srv.URL,
		CRMBaseURL:  srv.URL,
	})
	if err != nil {
		t.Fatalf("NewCollector failed: %v", err)
	}

	chk := col.Check(context.Background())
	if chk.Status != domain.CheckDegraded {
		t.Fatalf("expected CheckDegraded due to 403 on opaque-proj getIamPolicy, got %+v", chk)
	}

	ids, err := col.Collect(context.Background())
	if err != nil {
		t.Fatalf("Collect failed: %v", err)
	}
	if len(ids) != 2 {
		t.Fatalf("expected 2 identities (1 cross-project SA + 1 unverified opaque-proj), got %d: %+v", len(ids), ids)
	}

	var saID, unvID domain.CloudIdentity
	for _, id := range ids {
		if id.Kind == "service-account" {
			saID = id
		} else if id.UnverifiedReason != "" {
			unvID = id
		}
	}
	if saID.Privilege != domain.PrivilegeAdmin || saID.GCP == nil || saID.GCP.PoolID != "central-gh" {
		t.Fatalf("expected cross-project WIF SA enriched with PrivilegeAdmin, got %+v", saID)
	}
	if unvID.UnverifiedReason == "" {
		t.Fatalf("expected 403 on projects:getIamPolicy to produce an unverified identity")
	}
}
