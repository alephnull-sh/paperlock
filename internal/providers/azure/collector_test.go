package azureprovider

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"
	"github.com/alephnull-sh/paperlock/internal/domain"
)

type fakeTokenCred struct{}

func (fakeTokenCred) GetToken(_ context.Context, _ policy.TokenRequestOptions) (azcore.AccessToken, error) {
	return azcore.AccessToken{
		Token:     "test-bearer-token",
		ExpiresOn: time.Now().Add(time.Hour),
	}, nil
}

func TestCollect_GraphBetaAppsAndARMPreviewUAMIsWithFFIC(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/beta/organization":
			_, _ = w.Write([]byte(`{"value":[{"id":"tenant-1","displayName":"Acme Corp"}]}`))
		case "/beta/applications":
			_, _ = w.Write([]byte(`{"value":[{"id":"obj-1","appId":"app-1","displayName":"payments-deployer"}]}`))
		case "/beta/applications/obj-1/federatedIdentityCredentials":
			_, _ = w.Write([]byte(`{"value":[{"id":"fic-1","name":"flex-main","issuer":"https://token.actions.githubusercontent.com","audiences":["api://AzureADTokenExchange"],"claimsMatchingExpression":{"value":"claims['sub'] matches 'repo:acme/payments:ref:refs/heads/*'","languageVersion":1}}]}`))
		case "/subscriptions/sub-123/providers/Microsoft.ManagedIdentity/userAssignedIdentities":
			if r.URL.Query().Get("api-version") != uamiAPIVersion {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			_, _ = w.Write([]byte(`{"value":[{"id":"/subscriptions/sub-123/resourceGroups/rg-prod/providers/Microsoft.ManagedIdentity/userAssignedIdentities/uami-deploy","name":"uami-deploy","properties":{"clientId":"client-uami","principalId":"prin-uami"}}]}`))
		case "/subscriptions/sub-123/resourceGroups/rg-prod/providers/Microsoft.ManagedIdentity/userAssignedIdentities/uami-deploy/federatedIdentityCredentials":
			_, _ = w.Write([]byte(`{"value":[{"id":"fic-uami","name":"prod-env","properties":{"issuer":"https://token.actions.githubusercontent.com","subject":"repo:acme/infra:environment:prod","audiences":["api://AzureADTokenExchange"]}}]}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	col, err := NewCollector(Config{
		IncludeEntraApps: true,
		Subscriptions:    []string{"sub-123"},
		Credential:       fakeTokenCred{},
		GraphBaseURL:     srv.URL,
		ARMBaseURL:       srv.URL,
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
		t.Fatalf("expected 2 Azure identities (1 Entra App + 1 ARM UAMI), got %d", len(ids))
	}
	if ids[0].Azure.Credentials[0].ClaimsMatchingExpression == nil {
		t.Fatalf("expected Graph /beta FFIC expression to be captured, got %+v", ids[0].Azure)
	}
	if ids[1].Kind != "user-assigned-managed-identity" || ids[1].AccountScope != "sub-123" {
		t.Fatalf("unexpected ARM UAMI identity: %+v", ids[1])
	}
}
