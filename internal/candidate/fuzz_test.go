package candidate

import (
	"encoding/json"
	"testing"

	"github.com/alephnull-sh/paperlock/internal/domain"
	awspolicy "github.com/alephnull-sh/paperlock/internal/policy/aws"
	azurepolicy "github.com/alephnull-sh/paperlock/internal/policy/azure"
	gcppolicy "github.com/alephnull-sh/paperlock/internal/policy/gcp"
)

func FuzzLoadCandidateAndDialects(f *testing.F) {
	f.Add([]byte(`{"format_version":"1.2","resource_changes":[]}`))
	f.Add([]byte(`{"Statement":[{"Effect":"Allow","Principal":{"Federated":"token.actions.githubusercontent.com"},"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringLike":{"token.actions.githubusercontent.com:sub":"repo:acme/*"}}}]}`))
	f.Add([]byte(`{"issuer":"https://token.actions.githubusercontent.com","claimsMatchingExpression":{"value":"(claims['sub'] matches 'repo:acme/*') and claims['aud'] eq 'api://AzureADTokenExchange'","languageVersion":1}}`))
	f.Add([]byte(`{"oidc":{"issuerUri":"https://token.actions.githubusercontent.com"},"attributeMapping":{"google.subject":"assertion.sub"},"attributeCondition":"assertion.repository_owner == 'acme' && assertion.ref.startsWith('refs/heads/')"}`))

	probe := domain.NewClaimBag(
		domain.GitHubActionsIssuer,
		"repo:acme/infra:ref:refs/heads/main",
		[]string{"sts.amazonaws.com", "api://AzureADTokenExchange"},
		map[string]any{"repository": "acme/infra", "repository_owner": "acme", "ref": "refs/heads/main"},
	)

	f.Fuzz(func(t *testing.T, data []byte) {
		// 1. Candidate loader must never panic on arbitrary bytes
		ids, err := LoadBytes("fuzz.json", data)
		if err == nil {
			for _, id := range ids {
				switch id.Provider {
				case domain.ProviderAWS:
					rules, _ := awspolicy.Compile(id.AWS)
					for _, r := range rules {
						_, _ = r.Evaluate(probe)
					}
				case domain.ProviderAzure:
					rules, _ := azurepolicy.Compile(id.Azure)
					for _, r := range rules {
						_, _ = r.Evaluate(probe)
					}
				case domain.ProviderGCP:
					rules, _ := gcppolicy.Compile(id.GCP)
					for _, r := range rules {
						_, _ = r.Evaluate(probe)
					}
				}
			}
		}

		// 2. Direct FFIC expression fuzzing must never panic
		exprStr := string(data)
		azRules, _ := azurepolicy.Compile(&domain.AzureTrustSpec{
			Credentials: []domain.AzureFederatedCredential{
				{
					Name:      "fuzz",
					Issuer:    domain.GitHubActionsIssuer,
					Audiences: []string{"api://AzureADTokenExchange"},
					ClaimsMatchingExpression: &domain.AzureClaimsMatchingExprSpec{
						LanguageVersion: 1,
						Value:           exprStr,
					},
				},
			},
		})
		for _, r := range azRules {
			_, _ = r.Evaluate(probe)
		}

		// 3. Direct AWS raw JSON fuzzing must never panic
		awsRules, _ := awspolicy.Compile(&domain.AWSRoleTrust{
			RoleARN:                  "arn:aws:iam::1:role/fuzz",
			AssumeRolePolicyDocument: json.RawMessage(data),
		})
		for _, r := range awsRules {
			_, _ = r.Evaluate(probe)
		}
	})
}
