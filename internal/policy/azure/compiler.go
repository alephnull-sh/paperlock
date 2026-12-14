package azurepolicy

import (
	"fmt"
	"slices"
	"strings"

	"github.com/alephnull-sh/paperlock/internal/domain"
	"github.com/alephnull-sh/paperlock/internal/policy"
)

const DefaultAzureAudience = "api://AzureADTokenExchange"

// Compile compiles classic and flexible Federated Identity Credentials on an
// Azure Entra Application or ARM User-Assigned Managed Identity into CompiledRules.
func Compile(spec *domain.AzureTrustSpec) ([]policy.CompiledRule, error) {
	if spec == nil || len(spec.Credentials) == 0 {
		return nil, nil
	}

	var rules []policy.CompiledRule
	for idx, cred := range spec.Credentials {
		normIssuer := strings.TrimRight(strings.TrimSpace(cred.Issuer), "/")
		if !strings.EqualFold(normIssuer, domain.GitHubActionsIssuer) {
			continue
		}
		rules = append(rules, compileCredential(idx, cred))
	}
	return rules, nil
}

type azureRule struct {
	id         string
	name       string
	audiences  []string
	exactSub   *string
	fficAST    fficNode
	compileErr error
	hints      policy.ScopeHints
}

func (r *azureRule) ID() string          { return r.id }
func (r *azureRule) Description() string { return fmt.Sprintf("Azure Federated Credential %s", r.name) }
func (r *azureRule) Disabled() bool      { return false }
func (r *azureRule) Hints() policy.ScopeHints {
	return r.hints
}

func (r *azureRule) Evaluate(bag domain.ClaimBag) (bool, error) {
	if r.compileErr != nil {
		return false, r.compileErr
	}
	if !strings.EqualFold(strings.TrimRight(bag.Issuer, "/"), domain.GitHubActionsIssuer) {
		return false, nil
	}
	effectiveAuds := r.audiences
	if len(effectiveAuds) == 0 {
		effectiveAuds = []string{DefaultAzureAudience}
	}
	matchedAud := false
	for _, reqAud := range bag.Audiences {
		if slices.Contains(effectiveAuds, reqAud) {
			matchedAud = true
			break
		}
	}
	if !matchedAud {
		return false, nil
	}
	if r.exactSub != nil {
		return bag.Subject == *r.exactSub, nil
	}
	if r.fficAST != nil {
		return r.fficAST.eval(bag), nil
	}
	return false, nil
}

func compileCredential(idx int, cred domain.AzureFederatedCredential) *azureRule {
	ruleID := cred.Name
	if strings.TrimSpace(ruleID) == "" {
		if cred.ID != "" {
			ruleID = cred.ID
		} else {
			ruleID = fmt.Sprintf("fic-%d", idx)
		}
	}

	auds := slices.Clone(cred.Audiences)
	hints := policy.ScopeHints{
		Issuers:              []string{domain.GitHubActionsIssuer},
		Audiences:            slices.Clone(auds),
		MissingAudienceCheck: len(auds) == 0,
	}
	if len(hints.Audiences) == 0 {
		hints.Audiences = []string{DefaultAzureAudience}
	}

	r := &azureRule{
		id:        ruleID,
		name:      ruleID,
		audiences: auds,
		hints:     hints,
	}

	hasSubject := cred.Subject != nil && strings.TrimSpace(*cred.Subject) != ""
	hasFFIC := cred.ClaimsMatchingExpression != nil && strings.TrimSpace(cred.ClaimsMatchingExpression.Value) != ""

	if hasFFIC {
		langVer := cred.ClaimsMatchingExpression.LanguageVersion
		if langVer != 0 && langVer != 1 {
			r.compileErr = &policy.UnsupportedExpressionError{
				Dialect: "entra-ffic",
				Reason:  fmt.Sprintf("unsupported claimsMatchingExpression languageVersion %d", langVer),
			}
			return r
		}
		ast, err := parseFFICExpression(cred.ClaimsMatchingExpression.Value)
		if err != nil {
			r.compileErr = err
			return r
		}
		selectors, opaqueReason, dnfErr := extractFFICSelectors(ast)
		if dnfErr != nil {
			r.compileErr = dnfErr
			return r
		}
		r.fficAST = ast
		r.hints.Selectors = selectors
		r.hints.OpaqueConstraintReason = opaqueReason
		return r
	}

	if hasSubject {
		sub := *cred.Subject
		r.exactSub = &sub
		r.hints.Selectors = []policy.TargetSelector{
			policy.ParseGitHubSubjectPattern(sub, false),
		}
		return r
	}

	r.compileErr = &policy.UnsupportedExpressionError{
		Dialect: "entra-ffic",
		Reason:  "federated credential has neither subject nor claimsMatchingExpression",
	}
	return r
}
