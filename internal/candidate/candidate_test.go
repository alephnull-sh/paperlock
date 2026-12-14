package candidate

import (
	"os"
	"path/filepath"
	"strings"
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
	if rep.ExitCode != 2 || rep.Summary.UnverifiedCount != 1 {
		t.Fatalf("expected ExitCode=2 and UnverifiedCount=1, got ExitCode=%d summary=%+v", rep.ExitCode, rep.Summary)
	}
}

func TestAdversarialTerraformPlan_NestedUnknownsExternalPoolsAndInlineAdmin(t *testing.T) {
	// 1. Nested after_unknown map inside azapi_resource.body AND GCP oidc block
	// 2. Standalone google_service_account_iam_member referencing an external remote-state WIF pool
	// 3. Confirmed EC2 service role with after_unknown assume_role_policy (must NOT trigger false-positive unverified!)
	// 4. AWS OIDC role with inline aws_iam_role_policy granting Action="*" -> PrivilegeAdmin!
	rawPlan := []byte(`{
		"format_version": "1.2",
		"configuration": {
			"root_module": {
				"resources": [
					{
						"address": "aws_iam_role.ec2_worker",
						"mode": "managed",
						"type": "aws_iam_role",
						"name": "ec2_worker",
						"expressions": {
							"assume_role_policy": {"references": ["data.aws_iam_policy_document.ec2_trust.json"]}
						}
					},
					{
						"address": "data.aws_iam_policy_document.ec2_trust",
						"mode": "data",
						"type": "aws_iam_policy_document",
						"name": "ec2_trust",
						"expressions": {
							"statement": [{"principals": [{"identifiers": {"constant_value": ["ec2.amazonaws.com"]}}]}]
						}
					},
					{
						"address": "aws_iam_role_policy.inline_star",
						"mode": "managed",
						"type": "aws_iam_role_policy",
						"name": "inline_star",
						"expressions": {
							"role": {"references": ["aws_iam_role.oidc_prefix.id"]}
						}
					}
				]
			}
		},
		"resource_changes": [
			{
				"address": "aws_iam_role.ec2_worker",
				"mode": "managed",
				"type": "aws_iam_role",
				"name": "ec2_worker",
				"change": {
					"actions": ["create"],
					"after": {"name": "ec2-worker"},
					"after_unknown": {"assume_role_policy": true}
				}
			},
			{
				"address": "aws_iam_role.oidc_prefix",
				"mode": "managed",
				"type": "aws_iam_role",
				"name": "oidc_prefix",
				"change": {
					"actions": ["create"],
					"after": {
						"name_prefix": "deploy-",
						"assume_role_policy": "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Principal\":{\"Federated\":\"arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com\"},\"Action\":\"*\",\"Condition\":{\"StringEquals\":{\"token.actions.githubusercontent.com:aud\":\"sts.amazonaws.com\"},\"StringLike\":{\"token.actions.githubusercontent.com:sub\":\"repo:acme/*\"}}}]}"
					},
					"after_unknown": {"name": true, "id": true}
				}
			},
			{
				"address": "aws_iam_role_policy.inline_star",
				"mode": "managed",
				"type": "aws_iam_role_policy",
				"name": "inline_star",
				"change": {
					"actions": ["create"],
					"after": {
						"policy": "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Action\":\"*\",\"Resource\":\"*\"}]}"
					},
					"after_unknown": {"role": true}
				}
			},
			{
				"address": "azapi_resource.nested_unknown_ffic",
				"mode": "managed",
				"type": "azapi_resource",
				"name": "nested_unknown_ffic",
				"change": {
					"actions": ["create"],
					"after": {
						"type": "Microsoft.ManagedIdentity/userAssignedIdentities/federatedIdentityCredentials@2025-01-31-preview",
						"name": "dyn-ffic",
						"body": {"properties": {"issuer": "https://token.actions.githubusercontent.com"}}
					},
					"after_unknown": {
						"body": {"properties": {"subject": true}}
					}
				}
			},
			{
				"address": "google_service_account_iam_member.remote_pool_binding",
				"mode": "managed",
				"type": "google_service_account_iam_member",
				"name": "remote_pool_binding",
				"change": {
					"actions": ["create"],
					"after": {
						"role": "roles/iam.workloadIdentityUser",
						"member": "principalSet://iam.googleapis.com/projects/999999/locations/global/workloadIdentityPools/shared-central-pool/attribute.repository/acme/app"
					},
					"after_unknown": {}
				}
			}
		]
	}`)

	ids, err := LoadBytes("adversarial.tfplan.json", rawPlan)
	if err != nil {
		t.Fatalf("LoadBytes failed: %v", err)
	}
	// Expect 3 identities (ec2_worker skipped, oidc_prefix + nested_unknown_ffic + remote_pool_binding present):
	if len(ids) != 3 {
		t.Fatalf("expected 3 identities (skipping ec2_worker), got %d: %+v", len(ids), ids)
	}

	unverifiedCount := 0
	foundInlineAdmin := false
	for _, id := range ids {
		if id.UnverifiedReason != "" {
			unverifiedCount++
		}
		if id.Provider == domain.ProviderAWS && id.Privilege == domain.PrivilegeAdmin {
			foundInlineAdmin = true
		}
	}
	if unverifiedCount != 2 {
		t.Fatalf("expected 2 unverified identities (nested azapi body + external GCP WIF pool), got %d: %+v", unverifiedCount, ids)
	}
	if !foundInlineAdmin {
		t.Fatalf("expected inline Action='*' policy joined via configuration reference to yield PrivilegeAdmin: %+v", ids)
	}
}

func TestLoadPaths_RejectsHCLAndEmptyDirectoriesLoudly(t *testing.T) {
	hclDir := t.TempDir()
	tfFile := filepath.Join(hclDir, "main.tf")
	if err := os.WriteFile(tfFile, []byte(`resource "aws_iam_role" "r" {}`), 0o600); err != nil {
		t.Fatal(err)
	}

	if _, err := LoadPaths([]string{tfFile}); err == nil || !strings.Contains(err.Error(), "terraform show -json") {
		t.Fatalf("expected .tf file to fail with terraform show -json guidance, got %v", err)
	}
	if _, err := LoadPaths([]string{hclDir}); err == nil || !strings.Contains(err.Error(), "terraform show -json") {
		t.Fatalf("expected .tf directory to fail with terraform show -json guidance, got %v", err)
	}
	emptyDir := t.TempDir()
	if _, err := LoadPaths([]string{emptyDir}); err == nil {
		t.Fatalf("expected empty candidate directory to fail loudly, got nil")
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
