package awsprovider

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/alephnull-sh/paperlock/internal/domain"
)

func TestCollect_DiscoversGitHubOIDCRolesAndPrivilegeHints(t *testing.T) {
	oidcTrustDoc := url.QueryEscape(`{
		"Version":"2012-10-17",
		"Statement":[{
			"Effect":"Allow",
			"Principal":{"Federated":"arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com"},
			"Action":"sts:AssumeRoleWithWebIdentity",
			"Condition":{"StringEquals":{"token.actions.githubusercontent.com:aud":"sts.amazonaws.com","token.actions.githubusercontent.com:sub":"repo:acme/infra:environment:prod"}}
		}]
	}`)
	ec2TrustDoc := url.QueryEscape(`{
		"Version":"2012-10-17",
		"Statement":[{"Effect":"Allow","Principal":{"Service":"ec2.amazonaws.com"},"Action":"sts:AssumeRole"}]
	}`)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		vals, _ := url.ParseQuery(string(body))
		w.Header().Set("Content-Type", "text/xml")

		switch vals.Get("Action") {
		case "GetCallerIdentity":
			_, _ = w.Write([]byte(`<GetCallerIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><GetCallerIdentityResult><Account>111122223333</Account><Arn>arn:aws:iam::111122223333:user/audit</Arn><UserId>AIDAEXAMPLE</UserId></GetCallerIdentityResult></GetCallerIdentityResponse>`))
		case "ListOpenIDConnectProviders":
			_, _ = w.Write([]byte(`<ListOpenIDConnectProvidersResponse xmlns="https://iam.amazonaws.com/doc/2010-05-08/"><ListOpenIDConnectProvidersResult><OpenIDConnectProviderList><member><Arn>arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com</Arn></member></OpenIDConnectProviderList></ListOpenIDConnectProvidersResult></ListOpenIDConnectProvidersResponse>`))
		case "GetOpenIDConnectProvider":
			_, _ = w.Write([]byte(`<GetOpenIDConnectProviderResponse xmlns="https://iam.amazonaws.com/doc/2010-05-08/"><GetOpenIDConnectProviderResult><Url>token.actions.githubusercontent.com</Url><ClientIDList><member>sts.amazonaws.com</member></ClientIDList><ThumbprintList><member>6938fd4d98bab03faadb97b34396831e3780aea1</member></ThumbprintList></GetOpenIDConnectProviderResult></GetOpenIDConnectProviderResponse>`))
		case "ListRoles":
			_, _ = fmt.Fprintf(w, `<ListRolesResponse xmlns="https://iam.amazonaws.com/doc/2010-05-08/"><ListRolesResult><IsTruncated>false</IsTruncated><Roles><member><RoleName>prod-deploy</RoleName><RoleId>AROA1</RoleId><Arn>arn:aws:iam::111122223333:role/prod-deploy</Arn><Path>/</Path><CreateDate>2026-01-01T00:00:00Z</CreateDate><AssumeRolePolicyDocument>%s</AssumeRolePolicyDocument></member><member><RoleName>ec2-worker</RoleName><RoleId>AROA2</RoleId><Arn>arn:aws:iam::111122223333:role/ec2-worker</Arn><Path>/</Path><CreateDate>2026-01-01T00:00:00Z</CreateDate><AssumeRolePolicyDocument>%s</AssumeRolePolicyDocument></member></Roles></ListRolesResult></ListRolesResponse>`, oidcTrustDoc, ec2TrustDoc)
		case "ListAttachedRolePolicies":
			_, _ = w.Write([]byte(`<ListAttachedRolePoliciesResponse xmlns="https://iam.amazonaws.com/doc/2010-05-08/"><ListAttachedRolePoliciesResult><IsTruncated>false</IsTruncated><AttachedPolicies><member><PolicyName>AdministratorAccess</PolicyName><PolicyArn>arn:aws:iam::aws:policy/AdministratorAccess</PolicyArn></member></AttachedPolicies></ListAttachedRolePoliciesResult></ListAttachedRolePoliciesResponse>`))
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	defer srv.Close()

	col, err := NewCollector(context.Background(), Config{
		BaseEndpoint: srv.URL,
		StaticCreds:  true,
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
	if len(ids) != 1 {
		t.Fatalf("expected 1 GitHub OIDC role (skipping ec2-worker), got %d", len(ids))
	}
	if ids[0].Name != "prod-deploy" || ids[0].Privilege != domain.PrivilegeAdmin || ids[0].AccountScope != "111122223333" {
		t.Fatalf("unexpected collected AWS identity: %+v", ids[0])
	}
}
