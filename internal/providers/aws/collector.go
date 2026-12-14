package awsprovider

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/alephnull-sh/paperlock/internal/domain"
	"github.com/alephnull-sh/paperlock/internal/httpx"
	awspolicy "github.com/alephnull-sh/paperlock/internal/policy/aws"
	"github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/sts"
)

// Config configures the read-only AWS IAM + STS collector.
type Config struct {
	Profile      string
	Region       string
	BaseEndpoint string
	StaticCreds  bool
	HTTPClient   *http.Client
	UserAgent    string
}

// Collector discovers AWS IAM Roles federated with GitHub Actions OIDC.
type Collector struct {
	iamClient *iam.Client
	stsClient *sts.Client
}

type guardedAWSHTTPClient struct {
	inner     aws.HTTPClient
	userAgent string
}

func (g *guardedAWSHTTPClient) Do(req *http.Request) (*http.Response, error) {
	if err := httpx.ValidateReadOnlyRequest(req); err != nil {
		return nil, err
	}
	if g.userAgent != "" {
		req.Header.Set("User-Agent", g.userAgent)
	}
	return g.inner.Do(req)
}

func NewCollector(ctx context.Context, cfg Config) (*Collector, error) {
	region := strings.TrimSpace(cfg.Region)
	if region == "" {
		region = "us-east-1"
	}

	var loadOpts []func(*awsconfig.LoadOptions) error
	loadOpts = append(loadOpts, awsconfig.WithRegion(region))
	if strings.TrimSpace(cfg.Profile) != "" {
		loadOpts = append(loadOpts, awsconfig.WithSharedConfigProfile(strings.TrimSpace(cfg.Profile)))
	}
	if cfg.StaticCreds {
		loadOpts = append(loadOpts, awsconfig.WithCredentialsProvider(
			credentials.NewStaticCredentialsProvider("AKIAIOSFODNN7EXAMPLE", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", ""),
		))
	}

	awsCfg, err := awsconfig.LoadDefaultConfig(ctx, loadOpts...)
	if err != nil {
		return nil, fmt.Errorf("load aws configuration: %w", err)
	}

	var baseHTTP aws.HTTPClient = awsCfg.HTTPClient
	if cfg.HTTPClient != nil {
		baseHTTP = cfg.HTTPClient
	}
	if baseHTTP == nil {
		baseHTTP = httpx.NewReadOnlyClient(httpx.DefaultTimeout, nil, cfg.UserAgent)
	}
	guarded := &guardedAWSHTTPClient{
		inner:     baseHTTP,
		userAgent: cfg.UserAgent,
	}

	iamOpts := []func(*iam.Options){
		func(o *iam.Options) { o.HTTPClient = guarded },
	}
	stsOpts := []func(*sts.Options){
		func(o *sts.Options) { o.HTTPClient = guarded },
	}
	if strings.TrimSpace(cfg.BaseEndpoint) != "" {
		ep := strings.TrimSpace(cfg.BaseEndpoint)
		iamOpts = append(iamOpts, func(o *iam.Options) { o.BaseEndpoint = aws.String(ep) })
		stsOpts = append(stsOpts, func(o *sts.Options) { o.BaseEndpoint = aws.String(ep) })
	}

	return &Collector{
		iamClient: iam.NewFromConfig(awsCfg, iamOpts...),
		stsClient: sts.NewFromConfig(awsCfg, stsOpts...),
	}, nil
}

// Check runs a read-only preflight check against AWS STS and IAM.
func (c *Collector) Check(ctx context.Context) domain.ProviderCheck {
	res := domain.ProviderCheck{
		Provider: "aws",
		Status:   domain.CheckOK,
	}

	caller, err := c.stsClient.GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{})
	if err != nil {
		res.Status = domain.CheckFailed
		res.Surfaces = append(res.Surfaces, domain.SurfaceCheck{
			Surface: "sts:GetCallerIdentity",
			Status:  domain.CheckFailed,
			Detail:  err.Error(),
		})
		return res
	}
	res.Identity = fmt.Sprintf("%s (account %s)", aws.ToString(caller.Arn), aws.ToString(caller.Account))
	res.Surfaces = append(res.Surfaces, domain.SurfaceCheck{
		Surface: "sts:GetCallerIdentity",
		Status:  domain.CheckOK,
		Detail:  res.Identity,
	})

	provOut, pErr := c.iamClient.ListOpenIDConnectProviders(ctx, &iam.ListOpenIDConnectProvidersInput{})
	if pErr != nil {
		res.Status = domain.CheckDegraded
		res.Surfaces = append(res.Surfaces, domain.SurfaceCheck{
			Surface: "iam:ListOpenIDConnectProviders",
			Status:  domain.CheckDegraded,
			Detail:  pErr.Error(),
		})
	} else {
		ghCount := 0
		for _, p := range provOut.OpenIDConnectProviderList {
			if strings.Contains(strings.ToLower(aws.ToString(p.Arn)), "token.actions.githubusercontent.com") {
				ghCount++
			}
		}
		res.Surfaces = append(res.Surfaces, domain.SurfaceCheck{
			Surface: "iam:ListOpenIDConnectProviders",
			Status:  domain.CheckOK,
			Detail:  fmt.Sprintf("%d GitHub OIDC provider(s) found", ghCount),
		})
	}

	_, rErr := c.iamClient.ListRoles(ctx, &iam.ListRolesInput{MaxItems: aws.Int32(1)})
	if rErr != nil {
		res.Status = domain.CheckFailed
		res.Surfaces = append(res.Surfaces, domain.SurfaceCheck{
			Surface: "iam:ListRoles",
			Status:  domain.CheckFailed,
			Detail:  rErr.Error(),
		})
	} else {
		res.Surfaces = append(res.Surfaces, domain.SurfaceCheck{
			Surface: "iam:ListRoles",
			Status:  domain.CheckOK,
			Detail:  "readable",
		})
	}
	return res
}

type oidcProviderMeta struct {
	clientIDs   []string
	thumbprints []string
}

// Collect discovers all IAM Roles whose AssumeRolePolicyDocument trusts GitHub Actions OIDC.
func (c *Collector) Collect(ctx context.Context) ([]domain.CloudIdentity, error) {
	var accountID string
	if caller, err := c.stsClient.GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{}); err == nil {
		accountID = aws.ToString(caller.Account)
	}

	providers := c.fetchGitHubOIDCProviders(ctx)

	var out []domain.CloudIdentity
	paginator := iam.NewListRolesPaginator(c.iamClient, &iam.ListRolesInput{})
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(ctx)
		if err != nil {
			return nil, fmt.Errorf("aws iam ListRoles: %w", err)
		}
		for _, role := range page.Roles {
			rawEncoded := aws.ToString(role.AssumeRolePolicyDocument)
			if rawEncoded == "" {
				continue
			}
			decoded, err := decodeAssumeRoleDoc(rawEncoded)
			if err != nil {
				continue
			}

			trust := &domain.AWSRoleTrust{
				RoleARN:                  aws.ToString(role.Arn),
				AssumeRolePolicyDocument: json.RawMessage(decoded),
			}
			attachMatchedProviderMeta(trust, decoded, providers)

			rules, err := awspolicy.Compile(trust)
			if err != nil || len(rules) == 0 {
				continue
			}

			roleName := aws.ToString(role.RoleName)
			attachedARNs, priv := c.inspectRolePrivilege(ctx, roleName)
			trust.AttachedPolicyARNs = attachedARNs

			acct := accountID
			if acct == "" {
				acct = extractAccountFromARN(trust.RoleARN)
			}

			out = append(out, domain.CloudIdentity{
				Provider:     domain.ProviderAWS,
				ID:           trust.RoleARN,
				Name:         roleName,
				AccountScope: acct,
				Kind:         "iam-role",
				Privilege:    priv,
				AWS:          trust,
			})
		}
	}
	return out, nil
}

func attachMatchedProviderMeta(trust *domain.AWSRoleTrust, decodedDoc string, providers map[string]oidcProviderMeta) {
	lowerDoc := strings.ToLower(decodedDoc)
	matchedSpecific := false
	for arn, meta := range providers {
		if strings.Contains(lowerDoc, strings.ToLower(arn)) {
			matchedSpecific = true
			trust.ProviderClientIDs = append(trust.ProviderClientIDs, meta.clientIDs...)
			trust.ProviderThumbprints = append(trust.ProviderThumbprints, meta.thumbprints...)
		}
	}
	if !matchedSpecific {
		for _, meta := range providers {
			trust.ProviderClientIDs = append(trust.ProviderClientIDs, meta.clientIDs...)
			trust.ProviderThumbprints = append(trust.ProviderThumbprints, meta.thumbprints...)
		}
	}
}

func (c *Collector) fetchGitHubOIDCProviders(ctx context.Context) map[string]oidcProviderMeta {
	out := make(map[string]oidcProviderMeta)
	listOut, err := c.iamClient.ListOpenIDConnectProviders(ctx, &iam.ListOpenIDConnectProvidersInput{})
	if err != nil {
		return out
	}
	for _, entry := range listOut.OpenIDConnectProviderList {
		arn := aws.ToString(entry.Arn)
		if !strings.Contains(strings.ToLower(arn), "token.actions.githubusercontent.com") {
			continue
		}
		detail, dErr := c.iamClient.GetOpenIDConnectProvider(ctx, &iam.GetOpenIDConnectProviderInput{
			OpenIDConnectProviderArn: entry.Arn,
		})
		if dErr != nil {
			continue
		}
		out[arn] = oidcProviderMeta{
			clientIDs:   detail.ClientIDList,
			thumbprints: detail.ThumbprintList,
		}
	}
	return out
}

func (c *Collector) inspectRolePrivilege(ctx context.Context, roleName string) ([]string, domain.PrivilegeTier) {
	if roleName == "" {
		return nil, domain.PrivilegeUnknown
	}

	var arns []string
	tier := domain.PrivilegeUnknown

	if resp, err := c.iamClient.ListAttachedRolePolicies(ctx, &iam.ListAttachedRolePoliciesInput{
		RoleName: aws.String(roleName),
	}); err == nil && len(resp.AttachedPolicies) > 0 {
		tier = domain.PrivilegeReadOnly
		for _, p := range resp.AttachedPolicies {
			pArn := aws.ToString(p.PolicyArn)
			pName := strings.ToLower(aws.ToString(p.PolicyName))
			arns = append(arns, pArn)
			tier = maxPrivilege(tier, classifyPolicyName(pName))
		}
	}

	// Optional inline policy inspection (gracefully skipped if auditor lacks ListRolePolicies / GetRolePolicy).
	if inlineOut, err := c.iamClient.ListRolePolicies(ctx, &iam.ListRolePoliciesInput{
		RoleName: aws.String(roleName),
	}); err == nil && len(inlineOut.PolicyNames) > 0 {
		for _, pName := range inlineOut.PolicyNames {
			polOut, gErr := c.iamClient.GetRolePolicy(ctx, &iam.GetRolePolicyInput{
				RoleName:   aws.String(roleName),
				PolicyName: aws.String(pName),
			})
			if gErr != nil {
				if tier == domain.PrivilegeReadOnly {
					tier = domain.PrivilegeUnknown
				}
				continue
			}
			docStr, dErr := decodeAssumeRoleDoc(aws.ToString(polOut.PolicyDocument))
			if dErr != nil {
				continue
			}
			inlineTier := ClassifyInlinePolicyJSON(docStr)
			if tier == domain.PrivilegeUnknown {
				tier = inlineTier
			} else {
				tier = maxPrivilege(tier, inlineTier)
			}
		}
	}

	return arns, tier
}

func classifyPolicyName(pName string) domain.PrivilegeTier {
	switch {
	case pName == "administratoraccess" || strings.Contains(pName, "iamfullaccess"):
		return domain.PrivilegeAdmin
	case strings.Contains(pName, "poweruser") || strings.Contains(pName, "fullaccess") ||
		strings.Contains(pName, "admin") || strings.Contains(pName, "write") || strings.Contains(pName, "deploy"):
		return domain.PrivilegeMutating
	case strings.Contains(pName, "readonly") || strings.Contains(pName, "viewonly") || strings.Contains(pName, "securityaudit"):
		return domain.PrivilegeReadOnly
	default:
		return domain.PrivilegeUnknown
	}
}

// ClassifyInlinePolicyJSON heuristically classifies an inline AWS IAM policy JSON
// document into admin, mutating, readonly, or unknown privilege tiers.
func ClassifyInlinePolicyJSON(rawJSON string) domain.PrivilegeTier {
	var doc struct {
		Statement json.RawMessage `json:"Statement"`
	}
	if err := json.Unmarshal([]byte(rawJSON), &doc); err != nil || len(doc.Statement) == 0 {
		return domain.PrivilegeUnknown
	}
	var stmts []struct {
		Effect string `json:"Effect"`
		Action any    `json:"Action"`
	}
	if doc.Statement[0] == '[' {
		if err := json.Unmarshal(doc.Statement, &stmts); err != nil {
			return domain.PrivilegeUnknown
		}
	} else {
		var single struct {
			Effect string `json:"Effect"`
			Action any    `json:"Action"`
		}
		if err := json.Unmarshal(doc.Statement, &single); err != nil {
			return domain.PrivilegeUnknown
		}
		stmts = append(stmts, single)
	}

	tier := domain.PrivilegeReadOnly
	sawAllow := false
	for _, st := range stmts {
		if !strings.EqualFold(strings.TrimSpace(st.Effect), "allow") {
			continue
		}
		actions := flattenActionStrings(st.Action)
		for _, act := range actions {
			sawAllow = true
			lower := strings.ToLower(strings.TrimSpace(act))
			switch {
			case lower == "*" || lower == "*:*" || lower == "iam:*":
				return domain.PrivilegeAdmin
			case isReadOnlyAction(lower):
				// stays ReadOnly unless another action escalates
			default:
				tier = maxPrivilege(tier, domain.PrivilegeMutating)
			}
		}
	}
	if !sawAllow {
		return domain.PrivilegeUnknown
	}
	return tier
}

func flattenActionStrings(raw any) []string {
	switch v := raw.(type) {
	case string:
		return []string{v}
	case []any:
		out := make([]string, 0, len(v))
		for _, item := range v {
			if s, ok := item.(string); ok {
				out = append(out, s)
			}
		}
		return out
	default:
		return nil
	}
}

func isReadOnlyAction(lower string) bool {
	verb := lower
	if idx := strings.IndexByte(lower, ':'); idx != -1 {
		verb = lower[idx+1:]
	}
	for _, roPrefix := range []string{"get", "list", "describe", "head", "batchget", "select"} {
		if strings.HasPrefix(verb, roPrefix) {
			return true
		}
	}
	return false
}

func maxPrivilege(a, b domain.PrivilegeTier) domain.PrivilegeTier {
	rank := func(p domain.PrivilegeTier) int {
		switch p {
		case domain.PrivilegeAdmin:
			return 4
		case domain.PrivilegeMutating:
			return 3
		case domain.PrivilegeUnknown:
			return 2
		case domain.PrivilegeReadOnly:
			return 1
		default:
			return 0
		}
	}
	if rank(b) > rank(a) {
		return b
	}
	return a
}

func decodeAssumeRoleDoc(s string) (string, error) {
	trimmed := strings.TrimSpace(s)
	if strings.HasPrefix(trimmed, "{") {
		return trimmed, nil
	}
	return url.QueryUnescape(trimmed)
}

func extractAccountFromARN(arn string) string {
	parts := strings.Split(arn, ":")
	if len(parts) >= 5 {
		return parts[4]
	}
	return ""
}
