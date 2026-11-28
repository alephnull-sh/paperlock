package gcpprovider

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"

	"github.com/alephnull-sh/paperlock/internal/domain"
	"github.com/alephnull-sh/paperlock/internal/httpx"
	gcppolicy "github.com/alephnull-sh/paperlock/internal/policy/gcp"
	"golang.org/x/oauth2"
	"golang.org/x/oauth2/google"
)

const (
	DefaultIAMBaseURL = "https://iam.googleapis.com"
	DefaultCRMBaseURL = "https://cloudresourcemanager.googleapis.com"
)

// Config configures the read-only Google Cloud Workload Identity Federation collector.
type Config struct {
	Projects    []string
	TokenSource oauth2.TokenSource
	IAMBaseURL  string
	CRMBaseURL  string
	HTTPClient  *http.Client
	UserAgent   string
}

type Collector struct {
	projects    []string
	tokenSource oauth2.TokenSource
	iamBase     string
	crmBase     string
	client      *http.Client
}

func NewCollector(ctx context.Context, cfg Config) (*Collector, error) {
	ts := cfg.TokenSource
	if ts == nil {
		var err error
		ts, err = resolveDefaultTokenSource(ctx)
		if err != nil {
			return nil, err
		}
	}
	iamBase := strings.TrimRight(strings.TrimSpace(cfg.IAMBaseURL), "/")
	if iamBase == "" {
		iamBase = DefaultIAMBaseURL
	}
	crmBase := strings.TrimRight(strings.TrimSpace(cfg.CRMBaseURL), "/")
	if crmBase == "" {
		crmBase = DefaultCRMBaseURL
	}
	hc := cfg.HTTPClient
	if hc == nil {
		hc = httpx.NewReadOnlyClient(httpx.DefaultTimeout, nil, cfg.UserAgent)
	}
	return &Collector{
		projects:    cfg.Projects,
		tokenSource: ts,
		iamBase:     iamBase,
		crmBase:     crmBase,
		client:      hc,
	}, nil
}

func resolveDefaultTokenSource(ctx context.Context) (oauth2.TokenSource, error) {
	for _, env := range []string{"GOOGLE_OAUTH_ACCESS_TOKEN", "CLOUDSDK_AUTH_ACCESS_TOKEN"} {
		if tok := strings.TrimSpace(os.Getenv(env)); tok != "" {
			return oauth2.StaticTokenSource(&oauth2.Token{AccessToken: tok}), nil
		}
	}
	creds, err := google.FindDefaultCredentials(ctx,
		"https://www.googleapis.com/auth/cloud-platform.read-only",
		"https://www.googleapis.com/auth/cloud-platform",
	)
	if err != nil {
		return nil, fmt.Errorf("locate google application default credentials: %w", err)
	}
	return creds.TokenSource, nil
}

func (c *Collector) headers(ctx context.Context) (map[string]string, error) {
	tok, err := c.tokenSource.Token()
	if err != nil {
		return nil, fmt.Errorf("acquire gcp access token: %w", err)
	}
	return map[string]string{
		"Authorization": "Bearer " + tok.AccessToken,
	}, nil
}

// Check runs read-only preflight checks against configured GCP projects.
func (c *Collector) Check(ctx context.Context) domain.ProviderCheck {
	res := domain.ProviderCheck{
		Provider: "gcp",
		Status:   domain.CheckOK,
	}
	hdrs, err := c.headers(ctx)
	if err != nil {
		res.Status = domain.CheckFailed
		res.Surfaces = append(res.Surfaces, domain.SurfaceCheck{
			Surface: "adc_authentication",
			Status:  domain.CheckFailed,
			Detail:  err.Error(),
		})
		return res
	}
	res.Identity = fmt.Sprintf("%d project(s)", len(c.projects))

	for _, proj := range c.projects {
		poolsURL := fmt.Sprintf("%s/v1/projects/%s/locations/global/workloadIdentityPools?pageSize=10",
			c.iamBase, url.PathEscape(proj))
		var poolsResp struct {
			WorkloadIdentityPools []any `json:"workloadIdentityPools"`
		}
		if _, pErr := httpx.DoJSON(ctx, c.client, http.MethodGet, poolsURL, hdrs, nil, &poolsResp); pErr != nil {
			res.Status = domain.CheckFailed
			res.Surfaces = append(res.Surfaces, domain.SurfaceCheck{
				Surface: "iam:workloadIdentityPools (" + proj + ")",
				Status:  domain.CheckFailed,
				Detail:  pErr.Error(),
			})
		} else {
			res.Surfaces = append(res.Surfaces, domain.SurfaceCheck{
				Surface: "iam:workloadIdentityPools (" + proj + ")",
				Status:  domain.CheckOK,
				Detail:  fmt.Sprintf("readable (%d pool(s) on first page)", len(poolsResp.WorkloadIdentityPools)),
			})
		}
	}
	return res
}

type wifProviderInfo struct {
	poolID           string
	providerID       string
	disabled         bool
	issuerURI        string
	allowedAudiences []string
	attributeMapping map[string]string
	attributeCond    string
}

type gcpIAMPolicy struct {
	Bindings []struct {
		Role      string   `json:"role"`
		Members   []string `json:"members"`
		Condition *struct {
			Expression string `json:"expression"`
		} `json:"condition"`
	} `json:"bindings"`
}

// Collect discovers GCP Workload Identity Pool Providers trusting GitHub OIDC
// and intersects them with Service Account and Project IAM bindings.
func (c *Collector) Collect(ctx context.Context) ([]domain.CloudIdentity, error) {
	hdrs, err := c.headers(ctx)
	if err != nil {
		return nil, err
	}

	var out []domain.CloudIdentity
	for _, proj := range c.projects {
		projIDs, err := c.collectProject(ctx, hdrs, proj)
		if err != nil {
			return nil, err
		}
		out = append(out, projIDs...)
	}
	return out, nil
}

func (c *Collector) collectProject(ctx context.Context, hdrs map[string]string, projectID string) ([]domain.CloudIdentity, error) {
	var projMeta struct {
		ProjectID     string `json:"projectId"`
		ProjectNumber string `json:"projectNumber"`
	}
	_, _ = httpx.DoJSON(ctx, c.client, http.MethodGet,
		fmt.Sprintf("%s/v1/projects/%s", c.crmBase, url.PathEscape(projectID)), hdrs, nil, &projMeta)
	projNumber := projMeta.ProjectNumber

	// 1. Discover GitHub OIDC WIF Providers in this project
	pools, err := c.listActivePools(ctx, hdrs, projectID)
	if err != nil {
		return nil, err
	}
	if len(pools) == 0 {
		return nil, nil
	}

	var ghProviders []wifProviderInfo
	for _, pool := range pools {
		if projNumber == "" {
			projNumber = extractProjectNumberFromResourceName(pool.Name)
		}
		provs, pErr := c.listGitHubProviders(ctx, hdrs, pool)
		if pErr != nil {
			return nil, pErr
		}
		ghProviders = append(ghProviders, provs...)
	}
	if len(ghProviders) == 0 {
		return nil, nil
	}

	// Group providers by poolID
	byPool := make(map[string][]wifProviderInfo)
	for _, p := range ghProviders {
		byPool[p.poolID] = append(byPool[p.poolID], p)
	}

	var out []domain.CloudIdentity
	policyReqBody := []byte(`{"options":{"requestedPolicyVersion":3}}`)

	// 2. Discover Service Account WIF impersonation bindings
	serviceAccounts, err := c.listServiceAccounts(ctx, hdrs, projectID)
	if err != nil {
		return nil, err
	}
	for _, sa := range serviceAccounts {
		var pol gcpIAMPolicy
		iamURL := fmt.Sprintf("%s/v1/%s:getIamPolicy", c.iamBase, sa.Name)
		if _, err := httpx.DoJSON(ctx, c.client, http.MethodPost, iamURL, hdrs, policyReqBody, &pol); err != nil {
			return nil, fmt.Errorf("getIamPolicy on service account %s: %w", sa.Email, err)
		}
		poolBindings := extractPoolBindings(pol)
		for poolID, bindings := range poolBindings {
			for _, prov := range byPool[poolID] {
				if projNumber == "" && len(bindings) > 0 {
					projNumber = extractProjectNumberFromMember(bindings[0].Member)
				}
				spec := &domain.GCPWorkloadTrust{
					ProjectID:     projectID,
					ProjectNumber: projNumber,
					PoolID:        prov.poolID,
					ProviderID:    prov.providerID,
					Disabled:      prov.disabled,
					IssuerURI:     prov.issuerURI,
					AllowedAuds:   prov.allowedAudiences,
					AttributeMap:  prov.attributeMapping,
					Condition:     prov.attributeCond,
					Bindings:      bindings,
				}
				if rules, cErr := gcppolicy.Compile(spec); cErr == nil && len(rules) > 0 {
					out = append(out, domain.CloudIdentity{
						Provider:     domain.ProviderGCP,
						ID:           fmt.Sprintf("gcp:sa/%s (provider:%s)", sa.Email, prov.providerID),
						Name:         sa.Email,
						AccountScope: projectID,
						Kind:         "service-account",
						GCP:          spec,
					})
				}
			}
		}
	}

	// 3. Discover direct Project IAM bindings referencing WIF principals
	var projPol gcpIAMPolicy
	projIAMURL := fmt.Sprintf("%s/v1/projects/%s:getIamPolicy", c.crmBase, url.PathEscape(projectID))
	if _, err := httpx.DoJSON(ctx, c.client, http.MethodPost, projIAMURL, hdrs, policyReqBody, &projPol); err == nil {
		poolBindings := extractPoolBindings(projPol)
		for poolID, bindings := range poolBindings {
			priv := classifyGCPRolesPrivilege(bindings)
			for _, prov := range byPool[poolID] {
				spec := &domain.GCPWorkloadTrust{
					ProjectID:     projectID,
					ProjectNumber: projNumber,
					PoolID:        prov.poolID,
					ProviderID:    prov.providerID,
					Disabled:      prov.disabled,
					IssuerURI:     prov.issuerURI,
					AllowedAuds:   prov.allowedAudiences,
					AttributeMap:  prov.attributeMapping,
					Condition:     prov.attributeCond,
					Bindings:      bindings,
				}
				if rules, cErr := gcppolicy.Compile(spec); cErr == nil && len(rules) > 0 {
					out = append(out, domain.CloudIdentity{
						Provider:     domain.ProviderGCP,
						ID:           fmt.Sprintf("gcp:project/%s (pool:%s/provider:%s)", projectID, poolID, prov.providerID),
						Name:         fmt.Sprintf("project:%s/%s", projectID, prov.providerID),
						AccountScope: projectID,
						Kind:         "project-iam-wif-binding",
						Privilege:    priv,
						GCP:          spec,
					})
				}
			}
		}
	}

	return out, nil
}

type rawPool struct {
	Name     string `json:"name"`
	State    string `json:"state"`
	Disabled bool   `json:"disabled"`
}

func (c *Collector) listActivePools(ctx context.Context, hdrs map[string]string, projectID string) ([]rawPool, error) {
	var out []rawPool
	pageToken := ""
	for {
		u := fmt.Sprintf("%s/v1/projects/%s/locations/global/workloadIdentityPools?pageSize=100",
			c.iamBase, url.PathEscape(projectID))
		if pageToken != "" {
			u += "&pageToken=" + url.QueryEscape(pageToken)
		}
		var page struct {
			WorkloadIdentityPools []rawPool `json:"workloadIdentityPools"`
			NextPageToken         string    `json:"nextPageToken"`
		}
		if _, err := httpx.DoJSON(ctx, c.client, http.MethodGet, u, hdrs, nil, &page); err != nil {
			return nil, fmt.Errorf("list workloadIdentityPools in %s: %w", projectID, err)
		}
		for _, p := range page.WorkloadIdentityPools {
			if p.State == "DELETED" {
				continue
			}
			out = append(out, p)
		}
		if page.NextPageToken == "" {
			break
		}
		pageToken = page.NextPageToken
	}
	return out, nil
}

func (c *Collector) listGitHubProviders(ctx context.Context, hdrs map[string]string, pool rawPool) ([]wifProviderInfo, error) {
	poolID := lastPathSegment(pool.Name)
	var out []wifProviderInfo
	pageToken := ""
	for {
		u := fmt.Sprintf("%s/v1/%s/providers?pageSize=100", c.iamBase, pool.Name)
		if pageToken != "" {
			u += "&pageToken=" + url.QueryEscape(pageToken)
		}
		var page struct {
			WorkloadIdentityPoolProviders []struct {
				Name               string            `json:"name"`
				State              string            `json:"state"`
				Disabled           bool              `json:"disabled"`
				AttributeMapping   map[string]string `json:"attributeMapping"`
				AttributeCondition string            `json:"attributeCondition"`
				OIDC               *struct {
					IssuerURI        string   `json:"issuerUri"`
					AllowedAudiences []string `json:"allowedAudiences"`
				} `json:"oidc"`
			} `json:"workloadIdentityPoolProviders"`
			NextPageToken string `json:"nextPageToken"`
		}
		if _, err := httpx.DoJSON(ctx, c.client, http.MethodGet, u, hdrs, nil, &page); err != nil {
			return nil, fmt.Errorf("list providers on pool %s: %w", pool.Name, err)
		}
		for _, pr := range page.WorkloadIdentityPoolProviders {
			if pr.State == "DELETED" || pr.OIDC == nil {
				continue
			}
			normIss := strings.TrimRight(strings.TrimSpace(pr.OIDC.IssuerURI), "/")
			if !strings.EqualFold(normIss, domain.GitHubActionsIssuer) {
				continue
			}
			out = append(out, wifProviderInfo{
				poolID:           poolID,
				providerID:       lastPathSegment(pr.Name),
				disabled:         pool.Disabled || pr.Disabled,
				issuerURI:        pr.OIDC.IssuerURI,
				allowedAudiences: pr.OIDC.AllowedAudiences,
				attributeMapping: pr.AttributeMapping,
				attributeCond:    pr.AttributeCondition,
			})
		}
		if page.NextPageToken == "" {
			break
		}
		pageToken = page.NextPageToken
	}
	return out, nil
}

type rawSA struct {
	Name  string `json:"name"`
	Email string `json:"email"`
}

func (c *Collector) listServiceAccounts(ctx context.Context, hdrs map[string]string, projectID string) ([]rawSA, error) {
	var out []rawSA
	pageToken := ""
	for {
		u := fmt.Sprintf("%s/v1/projects/%s/serviceAccounts?pageSize=100", c.iamBase, url.PathEscape(projectID))
		if pageToken != "" {
			u += "&pageToken=" + url.QueryEscape(pageToken)
		}
		var page struct {
			Accounts      []rawSA `json:"accounts"`
			NextPageToken string  `json:"nextPageToken"`
		}
		if _, err := httpx.DoJSON(ctx, c.client, http.MethodGet, u, hdrs, nil, &page); err != nil {
			return nil, fmt.Errorf("list serviceAccounts in %s: %w", projectID, err)
		}
		out = append(out, page.Accounts...)
		if page.NextPageToken == "" {
			break
		}
		pageToken = page.NextPageToken
	}
	return out, nil
}

func extractPoolBindings(pol gcpIAMPolicy) map[string][]domain.GCPIAMBinding {
	out := make(map[string][]domain.GCPIAMBinding)
	const marker = "/workloadIdentityPools/"
	for _, b := range pol.Bindings {
		condExpr := ""
		if b.Condition != nil {
			condExpr = b.Condition.Expression
		}
		for _, m := range b.Members {
			idx := strings.Index(m, marker)
			if idx == -1 {
				continue
			}
			rest := m[idx+len(marker):]
			slash := strings.IndexByte(rest, '/')
			if slash == -1 {
				continue
			}
			poolID := rest[:slash]
			out[poolID] = append(out[poolID], domain.GCPIAMBinding{
				Role:      b.Role,
				Member:    m,
				Condition: condExpr,
			})
		}
	}
	return out
}

func classifyGCPRolesPrivilege(bindings []domain.GCPIAMBinding) domain.PrivilegeTier {
	tier := domain.PrivilegeReadOnly
	for _, b := range bindings {
		r := strings.ToLower(b.Role)
		switch {
		case r == "roles/owner" || strings.HasSuffix(r, "admin"):
			tier = domain.PrivilegeAdmin
		case r == "roles/editor" || strings.Contains(r, "writer") || strings.Contains(r, "developer") || strings.Contains(r, "deployer"):
			if tier != domain.PrivilegeAdmin {
				tier = domain.PrivilegeMutating
			}
		case strings.Contains(r, "viewer") || strings.Contains(r, "reader"):
		default:
			if tier == domain.PrivilegeReadOnly {
				tier = domain.PrivilegeUnknown
			}
		}
	}
	return tier
}

func lastPathSegment(s string) string {
	idx := strings.LastIndexByte(s, '/')
	if idx == -1 {
		return s
	}
	return s[idx+1:]
}

func extractProjectNumberFromResourceName(name string) string {
	// e.g. projects/123456789/locations/global/workloadIdentityPools/gh
	parts := strings.Split(name, "/")
	if len(parts) >= 2 && parts[0] == "projects" {
		return parts[1]
	}
	return ""
}

func extractProjectNumberFromMember(member string) string {
	const marker = "//iam.googleapis.com/projects/"
	idx := strings.Index(member, marker)
	if idx == -1 {
		return ""
	}
	rest := member[idx+len(marker):]
	slash := strings.IndexByte(rest, '/')
	if slash == -1 {
		return ""
	}
	return rest[:slash]
}
