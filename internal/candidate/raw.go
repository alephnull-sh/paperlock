package candidate

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/alephnull-sh/paperlock/internal/domain"
	awspolicy "github.com/alephnull-sh/paperlock/internal/policy/aws"
	azurepolicy "github.com/alephnull-sh/paperlock/internal/policy/azure"
	gcppolicy "github.com/alephnull-sh/paperlock/internal/policy/gcp"
)

func parseRawAWSPolicy(source string, raw []byte) ([]domain.CloudIdentity, error) {
	baseName := strings.TrimSuffix(filepath.Base(source), filepath.Ext(source))
	if baseName == "" {
		baseName = "candidate-aws-role"
	}
	trust := &domain.AWSRoleTrust{
		RoleARN:                  "aws:candidate/" + baseName,
		AssumeRolePolicyDocument: json.RawMessage(raw),
	}
	rules, err := awspolicy.Compile(trust)
	if err != nil {
		return nil, fmt.Errorf("compile raw AWS trust policy %s: %w", source, err)
	}
	if len(rules) == 0 {
		return nil, nil
	}
	return []domain.CloudIdentity{
		{
			Provider:       domain.ProviderAWS,
			ID:             trust.RoleARN,
			Name:           baseName,
			Kind:           "raw-iam-trust-policy",
			SourceLocation: source,
			AWS:            trust,
		},
	}, nil
}

type flexibleAzureJSON struct {
	ID                       string   `json:"id"`
	Name                     string   `json:"name"`
	Issuer                   string   `json:"issuer"`
	Subject                  *string  `json:"subject"`
	Audiences                []string `json:"audiences"`
	Audience                 []string `json:"audience"`
	ClaimsMatchingExpression *struct {
		Value           string `json:"value"`
		LanguageVersion int    `json:"languageVersion"`
		LangVerSnake    int    `json:"language_version"`
	} `json:"claimsMatchingExpression"`
	ClaimsMatchingSnake *struct {
		Value        string `json:"value"`
		LangVerSnake int    `json:"language_version"`
		LangVerCamel int    `json:"languageVersion"`
	} `json:"claims_matching_expression"`
	Properties *struct {
		Issuer                   string   `json:"issuer"`
		Subject                  *string  `json:"subject"`
		Audiences                []string `json:"audiences"`
		ClaimsMatchingExpression *struct {
			Value           string `json:"value"`
			LanguageVersion int    `json:"languageVersion"`
		} `json:"claimsMatchingExpression"`
	} `json:"properties"`
}

func (f flexibleAzureJSON) toDomain(idx int) domain.AzureFederatedCredential {
	if f.Properties != nil && f.Issuer == "" {
		cred := domain.AzureFederatedCredential{
			ID:        f.ID,
			Name:      firstNonEmpty(f.Name, fmt.Sprintf("fic-%d", idx)),
			Issuer:    f.Properties.Issuer,
			Subject:   f.Properties.Subject,
			Audiences: f.Properties.Audiences,
		}
		if f.Properties.ClaimsMatchingExpression != nil && f.Properties.ClaimsMatchingExpression.Value != "" {
			cred.ClaimsMatchingExpression = &domain.AzureClaimsMatchingExprSpec{
				Value:           f.Properties.ClaimsMatchingExpression.Value,
				LanguageVersion: f.Properties.ClaimsMatchingExpression.LanguageVersion,
			}
		}
		if len(cred.Audiences) == 0 {
			cred.Audiences = []string{azurepolicy.DefaultAzureAudience}
		}
		return cred
	}

	auds := f.Audiences
	if len(auds) == 0 {
		auds = f.Audience
	}
	if len(auds) == 0 {
		auds = []string{azurepolicy.DefaultAzureAudience}
	}
	cred := domain.AzureFederatedCredential{
		ID:        f.ID,
		Name:      firstNonEmpty(f.Name, fmt.Sprintf("fic-%d", idx)),
		Issuer:    f.Issuer,
		Subject:   f.Subject,
		Audiences: auds,
	}
	if f.ClaimsMatchingExpression != nil && f.ClaimsMatchingExpression.Value != "" {
		lv := f.ClaimsMatchingExpression.LanguageVersion
		if lv == 0 {
			lv = f.ClaimsMatchingExpression.LangVerSnake
		}
		cred.ClaimsMatchingExpression = &domain.AzureClaimsMatchingExprSpec{
			Value:           f.ClaimsMatchingExpression.Value,
			LanguageVersion: lv,
		}
	} else if f.ClaimsMatchingSnake != nil && f.ClaimsMatchingSnake.Value != "" {
		lv := f.ClaimsMatchingSnake.LangVerSnake
		if lv == 0 {
			lv = f.ClaimsMatchingSnake.LangVerCamel
		}
		cred.ClaimsMatchingExpression = &domain.AzureClaimsMatchingExprSpec{
			Value:           f.ClaimsMatchingSnake.Value,
			LanguageVersion: lv,
		}
	}
	return cred
}

func parseRawAzureFIC(source string, raw []byte) ([]domain.CloudIdentity, error) {
	baseName := strings.TrimSuffix(filepath.Base(source), filepath.Ext(source))
	var listWrap struct {
		Value []flexibleAzureJSON `json:"value"`
	}
	var creds []domain.AzureFederatedCredential

	if err := json.Unmarshal(raw, &listWrap); err == nil && len(listWrap.Value) > 0 {
		for i, item := range listWrap.Value {
			creds = append(creds, item.toDomain(i))
		}
	} else {
		var single flexibleAzureJSON
		if err := json.Unmarshal(raw, &single); err != nil {
			return nil, fmt.Errorf("decode raw Azure FIC JSON %s: %w", source, err)
		}
		creds = append(creds, single.toDomain(0))
	}

	spec := &domain.AzureTrustSpec{Credentials: creds}
	rules, err := azurepolicy.Compile(spec)
	if err != nil {
		return nil, fmt.Errorf("compile raw Azure FIC %s: %w", source, err)
	}
	if len(rules) == 0 {
		return nil, nil
	}
	return []domain.CloudIdentity{
		{
			Provider:       domain.ProviderAzure,
			ID:             "azure:candidate/" + baseName,
			Name:           baseName,
			Kind:           "raw-federated-credential",
			SourceLocation: source,
			Azure:          spec,
		},
	}, nil
}

func parseRawGCPWIF(source string, raw []byte) ([]domain.CloudIdentity, error) {
	baseName := strings.TrimSuffix(filepath.Base(source), filepath.Ext(source))
	var doc struct {
		Name               string            `json:"name"`
		ProjectID          string            `json:"project_id"`
		ProjectNumber      string            `json:"project_number"`
		PoolID             string            `json:"pool_id"`
		ProviderID         string            `json:"provider_id"`
		Disabled           bool              `json:"disabled"`
		IssuerURI          string            `json:"issuer_uri"`
		IssuerURICamel     string            `json:"issuerUri"`
		AllowedAudiences   []string          `json:"allowed_audiences"`
		AttributeMapping   map[string]string `json:"attributeMapping"`
		AttributeMapSnake  map[string]string `json:"attribute_mapping"`
		AttributeCondition string            `json:"attributeCondition"`
		AttributeCondSnake string            `json:"attribute_condition"`
		OIDC               *struct {
			IssuerURI        string   `json:"issuerUri"`
			IssuerURISnake   string   `json:"issuer_uri"`
			AllowedAudiences []string `json:"allowedAudiences"`
			AllowedAudsSnake []string `json:"allowed_audiences"`
		} `json:"oidc"`
		Bindings []domain.GCPIAMBinding `json:"bindings"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("decode raw GCP WIF JSON %s: %w", source, err)
	}

	issuer := firstNonEmpty(doc.IssuerURI, doc.IssuerURICamel)
	auds := doc.AllowedAudiences
	if doc.OIDC != nil {
		issuer = firstNonEmpty(issuer, doc.OIDC.IssuerURI, doc.OIDC.IssuerURISnake)
		if len(auds) == 0 {
			if len(doc.OIDC.AllowedAudiences) > 0 {
				auds = doc.OIDC.AllowedAudiences
			} else {
				auds = doc.OIDC.AllowedAudsSnake
			}
		}
	}
	attrMap := doc.AttributeMapping
	if len(attrMap) == 0 {
		attrMap = doc.AttributeMapSnake
	}
	cond := firstNonEmpty(doc.AttributeCondition, doc.AttributeCondSnake)

	spec := &domain.GCPWorkloadTrust{
		ProjectID:     firstNonEmpty(doc.ProjectID, "candidate"),
		ProjectNumber: doc.ProjectNumber,
		PoolID:        firstNonEmpty(doc.PoolID, "pool"),
		ProviderID:    firstNonEmpty(doc.ProviderID, baseName),
		Disabled:      doc.Disabled,
		IssuerURI:     issuer,
		AllowedAuds:   auds,
		AttributeMap:  attrMap,
		Condition:     cond,
		Bindings:      doc.Bindings,
	}
	rules, err := gcppolicy.Compile(spec)
	if err != nil {
		return nil, fmt.Errorf("compile raw GCP WIF %s: %w", source, err)
	}
	if len(rules) == 0 {
		return nil, nil
	}
	return []domain.CloudIdentity{
		{
			Provider:       domain.ProviderGCP,
			ID:             "gcp:candidate/" + baseName,
			Name:           baseName,
			Kind:           "raw-wif-provider",
			SourceLocation: source,
			GCP:            spec,
		},
	}, nil
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}
