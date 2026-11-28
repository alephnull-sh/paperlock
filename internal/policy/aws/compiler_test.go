package awspolicy

import (
	"encoding/json"
	"errors"
	"net/url"
	"testing"

	"github.com/alephnull-sh/paperlock/internal/domain"
	"github.com/alephnull-sh/paperlock/internal/policy"
)

func TestCompile_StringLikeUnanchoredSiblingAndDenyOverride(t *testing.T) {
	rawDoc := `{
		"Version": "2012-10-17",
		"Statement": [
			{
				"Sid": "GitHubOIDC",
				"Effect": "Allow",
				"Principal": {
					"Federated": "arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com"
				},
				"Action": "sts:AssumeRoleWithWebIdentity",
				"Condition": {
					"StringEquals": {
						"token.actions.githubusercontent.com:aud": "sts.amazonaws.com"
					},
					"StringLike": {
						"token.actions.githubusercontent.com:sub": "repo:acme/app*"
					}
				}
			},
			{
				"Sid": "BlockSandbox",
				"Effect": "Deny",
				"Principal": "*",
				"Action": "sts:AssumeRoleWithWebIdentity",
				"Condition": {
					"StringEquals": {
						"token.actions.githubusercontent.com:repository": "acme/app-blocked"
					}
				}
			}
		]
	}`

	encoded := `"` + url.QueryEscape(rawDoc) + `"`
	rules, err := Compile(&domain.AWSRoleTrust{
		RoleARN:                  "arn:aws:iam::111122223333:role/deploy",
		AssumeRolePolicyDocument: json.RawMessage(encoded),
	})
	if err != nil {
		t.Fatalf("Compile failed: %v", err)
	}
	if len(rules) != 1 {
		t.Fatalf("expected 1 rule, got %d", len(rules))
	}

	rule := rules[0]
	hints := rule.Hints()
	if hints.MissingAudienceCheck {
		t.Fatalf("expected audience check to be detected")
	}
	if len(hints.Selectors) != 1 || !hints.Selectors[0].IsUnanchoredRepoPrefix {
		t.Fatalf("expected IsUnanchoredRepoPrefix=true, got %+v", hints.Selectors)
	}

	// Sibling repo `acme/app-sandbox` matches `repo:acme/app*`!
	siblingBag := domain.NewClaimBag(
		domain.GitHubActionsIssuer,
		"repo:acme/app-sandbox:ref:refs/heads/feature",
		[]string{"sts.amazonaws.com"},
		map[string]any{"repository": "acme/app-sandbox"},
	)
	ok, err := rule.Evaluate(siblingBag)
	if err != nil || !ok {
		t.Fatalf("expected sibling repo to match StringLike prefix: ok=%v err=%v", ok, err)
	}

	// Explicitly denied repo `acme/app-blocked` is rejected by Deny statement!
	blockedBag := domain.NewClaimBag(
		domain.GitHubActionsIssuer,
		"repo:acme/app-blocked:ref:refs/heads/main",
		[]string{"sts.amazonaws.com"},
		map[string]any{"repository": "acme/app-blocked"},
	)
	ok, err = rule.Evaluate(blockedBag)
	if err != nil || ok {
		t.Fatalf("expected Deny statement to reject acme/app-blocked: ok=%v err=%v", ok, err)
	}
}

func TestCompile_ForAllValuesVacuousTruthBypass(t *testing.T) {
	rawDoc := `{
		"Version": "2012-10-17",
		"Statement": {
			"Effect": "Allow",
			"Principal": {
				"Federated": "arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com"
			},
			"Action": "sts:AssumeRoleWithWebIdentity",
			"Condition": {
				"ForAllValues:StringEquals": {
					"token.actions.githubusercontent.com:sub": "repo:acme/prod:environment:production",
					"token.actions.githubusercontent.com:environment": "production"
				}
			}
		}
	}`

	rules, err := Compile(&domain.AWSRoleTrust{
		RoleARN:                  "arn:aws:iam::111122223333:role/vacuous",
		AssumeRolePolicyDocument: json.RawMessage(rawDoc),
	})
	if err != nil || len(rules) != 1 {
		t.Fatalf("Compile failed: %v", err)
	}
	rule := rules[0]
	if !rule.Hints().MissingAudienceCheck {
		t.Fatalf("expected MissingAudienceCheck=true")
	}
	if len(rule.Hints().VacuousKeys) != 2 {
		t.Fatalf("expected 2 vacuous keys, got %v", rule.Hints().VacuousKeys)
	}

	// Token with NO `environment` claim passes `ForAllValues:StringEquals` on `environment`!
	noEnvBag := domain.NewClaimBag(
		domain.GitHubActionsIssuer,
		"repo:acme/prod:environment:production",
		[]string{"sts.amazonaws.com"},
		map[string]any{}, // `environment` absent!
	)
	ok, err := rule.Evaluate(noEnvBag)
	if err != nil || !ok {
		t.Fatalf("expected ForAllValues vacuous truth to evaluate true when environment claim is absent: ok=%v err=%v", ok, err)
	}
}

func TestCompile_UnsupportedConditionSurfacesTypedError(t *testing.T) {
	rawDoc := `{
		"Version": "2012-10-17",
		"Statement": [{
			"Effect": "Allow",
			"Principal": {"Federated": "arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com"},
			"Action": "sts:AssumeRoleWithWebIdentity",
			"Condition": {
				"IpAddress": {"aws:SourceIp": "10.0.0.0/8"}
			}
		}]
	}`
	rules, err := Compile(&domain.AWSRoleTrust{
		RoleARN:                  "arn:aws:iam::111122223333:role/ip-gated",
		AssumeRolePolicyDocument: json.RawMessage(rawDoc),
	})
	if err != nil || len(rules) != 1 {
		t.Fatalf("unexpected compile failure: %v", err)
	}
	bag := domain.NewClaimBag(domain.GitHubActionsIssuer, "repo:acme/app:ref:refs/heads/main", []string{"sts.amazonaws.com"}, nil)
	_, evalErr := rules[0].Evaluate(bag)
	var unsup *policy.UnsupportedExpressionError
	if !errors.As(evalErr, &unsup) {
		t.Fatalf("expected UnsupportedExpressionError, got %v", evalErr)
	}
}
