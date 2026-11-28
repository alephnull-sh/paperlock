package gcpprovider

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/alephnull-sh/paperlock/internal/domain"
	"golang.org/x/oauth2"
)

func TestCollect_DiscoversServiceAccountAndDirectProjectWIFBindings(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/projects/prod-42":
			_, _ = w.Write([]byte(`{"projectId":"prod-42","projectNumber":"123456789012"}`))
		case "/v1/projects/prod-42/locations/global/workloadIdentityPools":
			_, _ = w.Write([]byte(`{"workloadIdentityPools":[{"name":"projects/123456789012/locations/global/workloadIdentityPools/gh-pool","state":"ACTIVE"}]}`))
		case "/v1/projects/123456789012/locations/global/workloadIdentityPools/gh-pool/providers":
			_, _ = w.Write([]byte(`{"workloadIdentityPoolProviders":[{"name":"projects/123456789012/locations/global/workloadIdentityPools/gh-pool/providers/gh-prov","state":"ACTIVE","attributeMapping":{"google.subject":"assertion.sub","attribute.repository":"assertion.repository"},"attributeCondition":"assertion.repository_owner == 'acme'","oidc":{"issuerUri":"https://token.actions.githubusercontent.com"}}]}`))
		case "/v1/projects/prod-42/serviceAccounts":
			_, _ = w.Write([]byte(`{"accounts":[{"name":"projects/prod-42/serviceAccounts/ci-release@prod-42.iam.gserviceaccount.com","email":"ci-release@prod-42.iam.gserviceaccount.com"}]}`))
		case "/v1/projects/prod-42/serviceAccounts/ci-release@prod-42.iam.gserviceaccount.com:getIamPolicy":
			_, _ = w.Write([]byte(`{"bindings":[{"role":"roles/iam.workloadIdentityUser","members":["principalSet://iam.googleapis.com/projects/123456789012/locations/global/workloadIdentityPools/gh-pool/attribute.repository/acme/public-sdk"]}]}`))
		case "/v1/projects/prod-42:getIamPolicy":
			_, _ = w.Write([]byte(`{"bindings":[{"role":"roles/storage.admin","members":["principal://iam.googleapis.com/projects/123456789012/locations/global/workloadIdentityPools/gh-pool/subject/repo:acme/infra:environment:prod"]}]}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	col, err := NewCollector(context.Background(), Config{
		Projects:    []string{"prod-42"},
		TokenSource: oauth2.StaticTokenSource(&oauth2.Token{AccessToken: "test-gcp-token"}),
		IAMBaseURL:  srv.URL,
		CRMBaseURL:  srv.URL,
	})
	if err != nil {
		t.Fatalf("NewCollector failed: %v", err)
	}

	chk := col.Check(context.Background())
	if chk.Status != domain.CheckOK {
		t.Fatalf("expected CheckOK, got %+v", chk)
	}

	ids, err := col.Collect(context.Background())
	if err != nil {
		t.Fatalf("Collect failed: %v", err)
	}
	if len(ids) != 2 {
		t.Fatalf("expected 2 GCP identities (1 Service Account + 1 direct Project WIF binding), got %d", len(ids))
	}
	if ids[0].Kind != "service-account" || ids[1].Kind != "project-iam-wif-binding" || ids[1].Privilege != domain.PrivilegeAdmin {
		t.Fatalf("unexpected GCP identities: %+v", ids)
	}
}
