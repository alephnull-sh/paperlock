package azureprovider

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"
	"github.com/Azure/azure-sdk-for-go/sdk/azidentity"
	"github.com/alephnull-sh/paperlock/internal/domain"
	"github.com/alephnull-sh/paperlock/internal/httpx"
	azurepolicy "github.com/alephnull-sh/paperlock/internal/policy/azure"
)

const (
	DefaultGraphBaseURL = "https://graph.microsoft.com"
	DefaultARMBaseURL   = "https://management.azure.com"
	graphDefaultScope   = "https://graph.microsoft.com/.default"
	armDefaultScope     = "https://management.azure.com/.default"
	uamiAPIVersion      = "2025-01-31-preview"
	defaultConcurrency  = 8
)

// Config configures the read-only Microsoft Entra ID (Graph /beta) and Azure
// ARM (User-Assigned Managed Identity 2025-01-31-preview) collector.
type Config struct {
	IncludeEntraApps bool
	AppIDs           []string
	Subscriptions    []string
	Credential       azcore.TokenCredential
	GraphBaseURL     string
	ARMBaseURL       string
	HTTPClient       *http.Client
	Concurrency      int
	UserAgent        string
}

type Collector struct {
	includeEntra  bool
	appIDs        []string
	subscriptions []string
	cred          azcore.TokenCredential
	graphBase     string
	armBase       string
	client        *http.Client
	concurrency   int
}

func NewCollector(cfg Config) (*Collector, error) {
	cred := cfg.Credential
	if cred == nil {
		defaultCred, err := azidentity.NewDefaultAzureCredential(nil)
		if err != nil {
			return nil, fmt.Errorf("initialize azure default credential: %w", err)
		}
		cred = defaultCred
	}
	graphBase := strings.TrimRight(strings.TrimSpace(cfg.GraphBaseURL), "/")
	if graphBase == "" {
		graphBase = DefaultGraphBaseURL
	}
	armBase := strings.TrimRight(strings.TrimSpace(cfg.ARMBaseURL), "/")
	if armBase == "" {
		armBase = DefaultARMBaseURL
	}
	hc := cfg.HTTPClient
	if hc == nil {
		hc = httpx.NewReadOnlyClient(httpx.DefaultTimeout, nil, cfg.UserAgent)
	}
	conc := cfg.Concurrency
	if conc <= 0 {
		conc = defaultConcurrency
	}
	return &Collector{
		includeEntra:  cfg.IncludeEntraApps || len(cfg.AppIDs) > 0,
		appIDs:        slices.Clone(cfg.AppIDs),
		subscriptions: cfg.Subscriptions,
		cred:          cred,
		graphBase:     graphBase,
		armBase:       armBase,
		client:        hc,
		concurrency:   conc,
	}, nil
}

func (c *Collector) bearerHeaders(ctx context.Context, scope string) (map[string]string, error) {
	tok, err := c.cred.GetToken(ctx, policy.TokenRequestOptions{
		Scopes: []string{scope},
	})
	if err != nil {
		return nil, err
	}
	return map[string]string{
		"Authorization": "Bearer " + tok.Token,
	}, nil
}

// Check runs read-only preflight checks against Entra Graph `/beta` and/or ARM UAMIs.
func (c *Collector) Check(ctx context.Context) domain.ProviderCheck {
	res := domain.ProviderCheck{
		Provider: "azure",
		Status:   domain.CheckOK,
	}

	if c.includeEntra {
		hdrs, err := c.bearerHeaders(ctx, graphDefaultScope)
		if err != nil {
			res.Status = domain.CheckFailed
			res.Surfaces = append(res.Surfaces, domain.SurfaceCheck{
				Surface: "entra_graph_token",
				Status:  domain.CheckFailed,
				Detail:  err.Error(),
			})
		} else {
			var orgResp struct {
				Value []struct {
					ID          string `json:"id"`
					DisplayName string `json:"displayName"`
				} `json:"value"`
			}
			if _, oErr := httpx.DoJSON(ctx, c.client, http.MethodGet, c.graphBase+"/beta/organization?$select=id,displayName", hdrs, nil, &orgResp); oErr == nil && len(orgResp.Value) > 0 {
				res.Identity = fmt.Sprintf("tenant %s (%s)", orgResp.Value[0].ID, orgResp.Value[0].DisplayName)
			}
			var appProbe struct {
				Value []any `json:"value"`
			}
			if _, aErr := httpx.DoJSON(ctx, c.client, http.MethodGet, c.graphBase+"/beta/applications?$top=1&$select=id", hdrs, nil, &appProbe); aErr != nil {
				res.Status = domain.CheckFailed
				res.Surfaces = append(res.Surfaces, domain.SurfaceCheck{
					Surface: "graph:/beta/applications",
					Status:  domain.CheckFailed,
					Detail:  aErr.Error(),
				})
			} else {
				res.Surfaces = append(res.Surfaces, domain.SurfaceCheck{
					Surface: "graph:/beta/applications (classic + FFIC)",
					Status:  domain.CheckOK,
					Detail:  "readable",
				})
			}
		}
	}

	for _, sub := range c.subscriptions {
		hdrs, err := c.bearerHeaders(ctx, armDefaultScope)
		if err != nil {
			res.Status = domain.CheckFailed
			res.Surfaces = append(res.Surfaces, domain.SurfaceCheck{
				Surface: "arm_token (" + sub + ")",
				Status:  domain.CheckFailed,
				Detail:  err.Error(),
			})
			continue
		}
		probeURL := fmt.Sprintf("%s/subscriptions/%s/providers/Microsoft.ManagedIdentity/userAssignedIdentities?api-version=%s",
			c.armBase, url.PathEscape(sub), uamiAPIVersion)
		var uamiProbe struct {
			Value []any `json:"value"`
		}
		if _, uErr := httpx.DoJSON(ctx, c.client, http.MethodGet, probeURL, hdrs, nil, &uamiProbe); uErr != nil {
			res.Status = domain.CheckFailed
			res.Surfaces = append(res.Surfaces, domain.SurfaceCheck{
				Surface: "arm:userAssignedIdentities (" + sub + ")",
				Status:  domain.CheckFailed,
				Detail:  uErr.Error(),
			})
		} else {
			res.Surfaces = append(res.Surfaces, domain.SurfaceCheck{
				Surface: "arm:userAssignedIdentities (" + sub + ")",
				Status:  domain.CheckOK,
				Detail:  fmt.Sprintf("readable (%d UAMIs on first page)", len(uamiProbe.Value)),
			})
		}
	}
	return res
}

// Collect discovers Entra Application FICs/FFICs and ARM UAMI FICs/FFICs trusting GitHub OIDC.
func (c *Collector) Collect(ctx context.Context) ([]domain.CloudIdentity, error) {
	var all []domain.CloudIdentity
	if c.includeEntra {
		entraIDs, err := c.collectEntraApps(ctx)
		if err != nil {
			return nil, err
		}
		all = append(all, entraIDs...)
	}
	for _, sub := range c.subscriptions {
		uamiIDs, err := c.collectSubscriptionUAMIs(ctx, sub)
		if err != nil {
			return nil, err
		}
		all = append(all, uamiIDs...)
	}
	return all, nil
}

type graphApp struct {
	ID          string `json:"id"`
	AppID       string `json:"appId"`
	DisplayName string `json:"displayName"`
}

type graphFIC struct {
	ID                       string   `json:"id"`
	Name                     string   `json:"name"`
	Issuer                   string   `json:"issuer"`
	Subject                  *string  `json:"subject"`
	Audiences                []string `json:"audiences"`
	ClaimsMatchingExpression *struct {
		Value           string `json:"value"`
		LanguageVersion int    `json:"languageVersion"`
	} `json:"claimsMatchingExpression"`
}

func (c *Collector) collectEntraApps(ctx context.Context) ([]domain.CloudIdentity, error) {
	hdrs, err := c.bearerHeaders(ctx, graphDefaultScope)
	if err != nil {
		return nil, fmt.Errorf("acquire microsoft graph token: %w", err)
	}

	var apps []graphApp
	if len(c.appIDs) > 0 {
		for _, targetID := range c.appIDs {
			targetID = strings.TrimSpace(targetID)
			if targetID == "" {
				continue
			}
			// Try filter by appId (client ID) or id (object ID).
			escaped := strings.ReplaceAll(targetID, "'", "''")
			filterQuery := url.QueryEscape(fmt.Sprintf("appId eq '%s' or id eq '%s'", escaped, escaped))
			u := fmt.Sprintf("%s/beta/applications?$select=id,appId,displayName&$filter=%s", c.graphBase, filterQuery)
			var page struct {
				Value []graphApp `json:"value"`
			}
			if _, err := httpx.DoJSON(ctx, c.client, http.MethodGet, u, hdrs, nil, &page); err != nil {
				return nil, fmt.Errorf("lookup entra application %s: %w", targetID, err)
			}
			apps = append(apps, page.Value...)
		}
	} else {
		nextURL := c.graphBase + "/beta/applications?$select=id,appId,displayName&$top=100"
		for nextURL != "" {
			var page struct {
				Value    []graphApp `json:"value"`
				NextLink string     `json:"@odata.nextLink"`
			}
			if _, err := httpx.DoJSON(ctx, c.client, http.MethodGet, nextURL, hdrs, nil, &page); err != nil {
				return nil, fmt.Errorf("list entra applications (/beta): %w", err)
			}
			apps = append(apps, page.Value...)
			nextURL = page.NextLink
		}
	}

	if len(apps) == 0 {
		return nil, nil
	}

	jobs := make(chan graphApp, len(apps))
	for _, a := range apps {
		jobs <- a
	}
	close(jobs)

	var (
		mu       sync.Mutex
		wg       sync.WaitGroup
		fatalErr error
		out      []domain.CloudIdentity
	)
	workers := min(c.concurrency, len(apps))
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for app := range jobs {
				if ctx.Err() != nil {
					return
				}
				name := app.DisplayName
				if name == "" {
					name = app.AppID
				}
				ficURL := fmt.Sprintf("%s/beta/applications/%s/federatedIdentityCredentials", c.graphBase, url.PathEscape(app.ID))
				var ficResp struct {
					Value []graphFIC `json:"value"`
				}
				if _, fErr := httpx.DoJSON(ctx, c.client, http.MethodGet, ficURL, hdrs, nil, &ficResp); fErr != nil {
					var apiErr *httpx.APIError
					if errors.As(fErr, &apiErr) {
						if apiErr.IsNotFound() {
							// Application deleted concurrently during tenant enumeration.
							continue
						}
						if apiErr.IsPermissionDenied() {
							mu.Lock()
							out = append(out, domain.CloudIdentity{
								Provider:         domain.ProviderAzure,
								ID:               fmt.Sprintf("azure:app/%s (%s)", name, app.AppID),
								Name:             name,
								Kind:             "entra-application",
								UnverifiedReason: fmt.Sprintf("unable to read federatedIdentityCredentials on Entra application %s (%s): %v", name, app.AppID, apiErr),
							})
							mu.Unlock()
							continue
						}
					}
					mu.Lock()
					if fatalErr == nil {
						fatalErr = fmt.Errorf("get federatedIdentityCredentials for app %s: %w", app.ID, fErr)
					}
					mu.Unlock()
					return
				}
				if len(ficResp.Value) == 0 {
					continue
				}
				spec := &domain.AzureTrustSpec{
					ApplicationID: app.AppID,
					ObjectID:      app.ID,
					Credentials:   convertGraphFICs(ficResp.Value),
				}
				rules, cErr := azurepolicy.Compile(spec)
				if cErr != nil || len(rules) == 0 {
					continue
				}
				mu.Lock()
				out = append(out, domain.CloudIdentity{
					Provider: domain.ProviderAzure,
					ID:       fmt.Sprintf("azure:app/%s (%s)", name, app.AppID),
					Name:     name,
					Kind:     "entra-application",
					Azure:    spec,
				})
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if fatalErr != nil {
		return nil, fatalErr
	}
	slices.SortFunc(out, func(a, b domain.CloudIdentity) int {
		return strings.Compare(a.ID, b.ID)
	})
	return out, nil
}

func convertGraphFICs(raw []graphFIC) []domain.AzureFederatedCredential {
	out := make([]domain.AzureFederatedCredential, 0, len(raw))
	for _, f := range raw {
		cred := domain.AzureFederatedCredential{
			ID:        f.ID,
			Name:      f.Name,
			Issuer:    f.Issuer,
			Subject:   f.Subject,
			Audiences: f.Audiences,
		}
		if f.ClaimsMatchingExpression != nil && strings.TrimSpace(f.ClaimsMatchingExpression.Value) != "" {
			cred.ClaimsMatchingExpression = &domain.AzureClaimsMatchingExprSpec{
				Value:           f.ClaimsMatchingExpression.Value,
				LanguageVersion: f.ClaimsMatchingExpression.LanguageVersion,
			}
		}
		out = append(out, cred)
	}
	return out
}

type armUAMI struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	Properties struct {
		ClientID    string `json:"clientId"`
		PrincipalID string `json:"principalId"`
	} `json:"properties"`
}

type armFIC struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	Properties struct {
		Issuer                   string   `json:"issuer"`
		Subject                  *string  `json:"subject"`
		Audiences                []string `json:"audiences"`
		ClaimsMatchingExpression *struct {
			Value           string `json:"value"`
			LanguageVersion int    `json:"languageVersion"`
		} `json:"claimsMatchingExpression"`
	} `json:"properties"`
}

func (c *Collector) collectSubscriptionUAMIs(ctx context.Context, subID string) ([]domain.CloudIdentity, error) {
	hdrs, err := c.bearerHeaders(ctx, armDefaultScope)
	if err != nil {
		return nil, fmt.Errorf("acquire azure arm token: %w", err)
	}

	var uamis []armUAMI
	nextURL := fmt.Sprintf("%s/subscriptions/%s/providers/Microsoft.ManagedIdentity/userAssignedIdentities?api-version=%s",
		c.armBase, url.PathEscape(subID), uamiAPIVersion)

	for nextURL != "" {
		var page struct {
			Value    []armUAMI `json:"value"`
			NextLink string    `json:"nextLink"`
		}
		if _, err := httpx.DoJSON(ctx, c.client, http.MethodGet, nextURL, hdrs, nil, &page); err != nil {
			return nil, fmt.Errorf("list userAssignedIdentities in subscription %s: %w", subID, err)
		}
		uamis = append(uamis, page.Value...)
		nextURL = page.NextLink
	}

	var out []domain.CloudIdentity
	for _, uami := range uamis {
		if strings.TrimSpace(uami.ID) == "" {
			continue
		}
		ficURL := fmt.Sprintf("%s%s/federatedIdentityCredentials?api-version=%s", c.armBase, uami.ID, uamiAPIVersion)
		var ficResp struct {
			Value []armFIC `json:"value"`
		}
		if _, err := httpx.DoJSON(ctx, c.client, http.MethodGet, ficURL, hdrs, nil, &ficResp); err != nil {
			var apiErr *httpx.APIError
			if errors.As(err, &apiErr) && apiErr.IsPermissionDenied() {
				out = append(out, domain.CloudIdentity{
					Provider:         domain.ProviderAzure,
					ID:               uami.ID,
					Name:             uami.Name,
					AccountScope:     subID,
					Kind:             "user-assigned-managed-identity",
					UnverifiedReason: fmt.Sprintf("unable to read federatedIdentityCredentials on UAMI %s: %v", uami.ID, apiErr),
				})
				continue
			}
			return nil, fmt.Errorf("list federatedIdentityCredentials on UAMI %s: %w", uami.ID, err)
		}
		if len(ficResp.Value) == 0 {
			continue
		}
		creds := make([]domain.AzureFederatedCredential, 0, len(ficResp.Value))
		for _, rf := range ficResp.Value {
			fc := domain.AzureFederatedCredential{
				ID:        rf.ID,
				Name:      rf.Name,
				Issuer:    rf.Properties.Issuer,
				Subject:   rf.Properties.Subject,
				Audiences: rf.Properties.Audiences,
			}
			if rf.Properties.ClaimsMatchingExpression != nil && strings.TrimSpace(rf.Properties.ClaimsMatchingExpression.Value) != "" {
				fc.ClaimsMatchingExpression = &domain.AzureClaimsMatchingExprSpec{
					Value:           rf.Properties.ClaimsMatchingExpression.Value,
					LanguageVersion: rf.Properties.ClaimsMatchingExpression.LanguageVersion,
				}
			}
			creds = append(creds, fc)
		}

		spec := &domain.AzureTrustSpec{
			ApplicationID: uami.Properties.ClientID,
			ObjectID:      uami.Properties.PrincipalID,
			ResourceID:    uami.ID,
			Credentials:   creds,
		}
		rules, cErr := azurepolicy.Compile(spec)
		if cErr != nil || len(rules) == 0 {
			continue
		}
		out = append(out, domain.CloudIdentity{
			Provider:     domain.ProviderAzure,
			ID:           uami.ID,
			Name:         uami.Name,
			AccountScope: subID,
			Kind:         "user-assigned-managed-identity",
			Azure:        spec,
		})
	}
	return out, nil
}
