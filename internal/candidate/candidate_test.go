package candidate

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/alephnull-sh/paperlock/internal/domain"
	"github.com/alephnull-sh/paperlock/internal/resolver"
)

func TestLoadPaths_TerraformPlanJoinsModulesBindingsAndAzAPI(t *testing.T) {
	planPath := filepath.Join("..", "..", "testdata", "tfplan-candidate.json")
	ids, err := LoadPaths([]string{planPath})
	if err != nil {
		t.Fatalf("LoadPaths failed: %v", err)
	}

	// Expect 4 active identities (deleted_legacy_open_role must be ignored!):
	// 1. module.iam.aws_iam_role.prod_deploy (joined with prod_admin attachment -> PrivilegeAdmin!)
	// 2. azuread_application_flexible_federated_identity_credential.payments_main
	// 3. azapi_resource.uami_ffic
	// 4. google_iam_workload_identity_pool_provider.github_prov (no-op provider in planned_values joined with newly created google_service_account_iam_member!)
	if len(ids) != 4 {
		t.Fatalf("expected 4 planned identities, got %d: %+v", len(ids), ids)
	}

	byKind := make(map[string]domain.CloudIdentity)
	for _, id := range ids {
		byKind[id.Kind] = id
	}

	awsID := byKind["terraform-aws-iam-role"]
	if awsID.Privilege != domain.PrivilegeAdmin {
		t.Fatalf("expected AWS role privilege=admin via aws_iam_role_policy_attachment join, got %q", awsID.Privilege)
	}

	azAPI := byKind["terraform-azapi-fic"]
	if azAPI.Azure == nil || azAPI.Azure.Credentials[0].ClaimsMatchingExpression == nil {
		t.Fatalf("expected azapi_resource FFIC body to be extracted, got %+v", azAPI)
	}

	gcpID := byKind["terraform-gcp-wif-provider"]
	if gcpID.GCP == nil || len(gcpID.GCP.Bindings) != 1 {
		t.Fatalf("expected no-op GCP WIF provider to join with newly created IAM member binding, got %+v", gcpID.GCP)
	}
}

func TestAfterUnknownPolicyFailsClosedToUnverified(t *testing.T) {
	rawPlan := []byte(`{
		"format_version": "1.2",
		"resource_changes": [{
			"address": "aws_iam_role.dynamic_oidc",
			"mode": "managed",
			"type": "aws_iam_role",
			"name": "dynamic_oidc",
			"change": {
				"actions": ["create"],
				"after": {"name": "dynamic-oidc"},
				"after_unknown": {"assume_role_policy": true}
			}
		}]
	}`)

	ids, err := LoadBytes("dynamic.tfplan.json", rawPlan)
	if err != nil {
		t.Fatalf("LoadBytes failed: %v", err)
	}
	if len(ids) != 1 || ids[0].UnverifiedReason == "" {
		t.Fatalf("expected 1 unverified candidate identity, got %+v", ids)
	}

	rep, err := resolver.Evaluate(ids, domain.GitHubSnapshot{}, resolver.Options{})
	if err != nil {
		t.Fatalf("Evaluate failed: %v", err)
	}
	// Crucial safety invariant: unknown plan-time trust policy MUST exit 2 (unverified), NEVER exit 0!
	if rep.ExitCode != 2 || rep.Summary.UnverifiedCount != 1 {
		t.Fatalf("expected ExitCode=2 and UnverifiedCount=1, got ExitCode=%d summary=%+v", rep.ExitCode, rep.Summary)
	}
}

func TestLoadPaths_DirectoryOfRawPolicies(t *testing.T) {
	dir := t.TempDir()

	awsRaw := []byte(`{
		"Version": "2012-10-17",
		"Statement": [{
			"Effect": "Allow",
			"Principal": {"Federated": "arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com"},
			"Action": "sts:AssumeRoleWithWebIdentity",
			"Condition": {"StringEquals": {"token.actions.githubusercontent.com:aud": "sts.amazonaws.com", "token.actions.githubusercontent.com:sub": "repo:acme/infra:ref:refs/heads/main"}}
		}]
	}`)
	azureRaw := []byte(`{
		"name": "flex-cred",
		"issuer": "https://token.actions.githubusercontent.com",
		"audiences": ["api://AzureADTokenExchange"],
		"claimsMatchingExpression": {"value": "claims['sub'] eq 'repo:acme/infra:environment:prod'", "languageVersion": 1}
	}`)
	gcpRaw := []byte(`{
		"project_id": "p1",
		"pool_id": "pool1",
		"provider_id": "prov1",
		"oidc": {"issuerUri": "https://token.actions.githubusercontent.com"},
		"attributeMapping": {"google.subject": "assertion.sub"},
		"attributeCondition": "assertion.repository == 'acme/infra'"
	}`)

	if err := os.WriteFile(filepath.Join(dir, "01-aws.json"), awsRaw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "02-azure.json"), azureRaw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "03-gcp.json"), gcpRaw, 0o600); err != nil {
		t.Fatal(err)
	}

	ids, err := LoadPaths([]string{dir})
	if err != nil {
		t.Fatalf("LoadPaths(dir) failed: %v", err)
	}
	if len(ids) != 3 {
		t.Fatalf("expected 3 raw candidate identities across AWS/Azure/GCP, got %d", len(ids))
	}
}
