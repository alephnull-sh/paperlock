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
	BaseEndpoint string // Optional custom endpoint for testing / local mocks
	StaticCreds  bool   // Use dummy static creds with BaseEndpoint in tests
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
		region = "us-east-1" // IAM is global; us-east-1 is standard default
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
			if !strings.Contains(strings.ToLower(decoded), "assumerolewithwebidentity") &&
				!strings.Contains(strings.ToLower(decoded), "sts:*") {
				continue
			}

			trust := &domain.AWSRoleTrust{
				RoleARN:                  aws.ToString(role.Arn),
				AssumeRolePolicyDocument: json.RawMessage(decoded),
			}
			for _, meta := range providers {
				trust.ProviderClientIDs = append(trust.ProviderClientIDs, meta.clientIDs...)
				trust.ProviderThumbprints = append(trust.ProviderThumbprints, meta.thumbprints...)
			}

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
	resp, err := c.iamClient.ListAttachedRolePolicies(ctx, &iam.ListAttachedRolePoliciesInput{
		RoleName: aws.String(roleName),
	})
	if err != nil {
		// Optional enrichment: lack of iam:ListAttachedRolePolicies never fails discovery.
		return nil, domain.PrivilegeUnknown
	}
	if len(resp.AttachedPolicies) == 0 {
		return nil, domain.PrivilegeUnknown
	}

	arns := make([]string, 0, len(resp.AttachedPolicies))
	tier := domain.PrivilegeReadOnly
	hasAny := false

	for _, p := range resp.AttachedPolicies {
		pArn := aws.ToString(p.PolicyArn)
		pName := strings.ToLower(aws.ToString(p.PolicyName))
		arns = append(arns, pArn)
		hasAny = true

		switch {
		case pName == "administratoraccess" || strings.Contains(pName, "iamfullaccess"):
			tier = domain.PrivilegeAdmin
		case strings.Contains(pName, "poweruser") || strings.Contains(pName, "fullaccess") ||
			strings.Contains(pName, "admin") || strings.Contains(pName, "write") || strings.Contains(pName, "deploy"):
			if tier != domain.PrivilegeAdmin {
				tier = domain.PrivilegeMutating
			}
		case strings.Contains(pName, "readonly") || strings.Contains(pName, "viewonly") || strings.Contains(pName, "securityaudit"):
			// stays ReadOnly unless another policy escalates
		default:
			if tier == domain.PrivilegeReadOnly {
				tier = domain.PrivilegeUnknown
			}
		}
	}
	if !hasAny {
		return nil, domain.PrivilegeUnknown
	}
	return arns, tier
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
