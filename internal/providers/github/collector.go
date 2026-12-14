package githubprovider

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/alephnull-sh/paperlock/internal/domain"
	"github.com/alephnull-sh/paperlock/internal/httpx"
	"github.com/alephnull-sh/paperlock/internal/resolver"
)

const (
	DefaultBaseURL     = "https://api.github.com"
	defaultConcurrency = 6
	maxOwnerRepoPages  = 100 // 10,000 repositories
)

// Config configures the read-only GitHub REST API collector.
type Config struct {
	Token       string
	BaseURL     string
	HTTPClient  *http.Client
	Concurrency int
	UserAgent   string
}

// ResolveToken resolves a GitHub API token from explicit flag or standard env vars.
func ResolveToken(explicit string) string {
	if strings.TrimSpace(explicit) != "" {
		return strings.TrimSpace(explicit)
	}
	for _, env := range []string{"PAPERLOCK_GITHUB_TOKEN", "GITHUB_TOKEN", "GH_TOKEN"} {
		if v := strings.TrimSpace(os.Getenv(env)); v != "" {
			return v
		}
	}
	return ""
}

// Collector fetches read-only GitHub control-plane governance with strict
// verified vs. unverified vs. missing evidence typing.
type Collector struct {
	token       string
	baseURL     string
	client      *http.Client
	concurrency int
}

func NewCollector(cfg Config) *Collector {
	base := strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	if base == "" {
		base = DefaultBaseURL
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
		token:       ResolveToken(cfg.Token),
		baseURL:     base,
		client:      hc,
		concurrency: conc,
	}
}

func (c *Collector) headers() map[string]string {
	h := map[string]string{
		"Accept":               "application/vnd.github+json",
		"X-GitHub-Api-Version": "2022-11-28",
	}
	if c.token != "" {
		h["Authorization"] = "Bearer " + c.token
	}
	return h
}

func (c *Collector) getJSON(ctx context.Context, rawURL string, dst any) (http.Header, error) {
	return httpx.DoJSON(ctx, c.client, http.MethodGet, rawURL, c.headers(), nil, dst)
}

// Check runs a read-only preflight probe for `paperlock check`.
func (c *Collector) Check(ctx context.Context, sampleOrg, sampleRepo string) domain.ProviderCheck {
	res := domain.ProviderCheck{
		Provider: "github",
		Status:   domain.CheckOK,
	}

	var rl struct {
		Resources struct {
			Core struct {
				Limit     int `json:"limit"`
				Remaining int `json:"remaining"`
			} `json:"core"`
		} `json:"resources"`
	}
	hdr, err := c.getJSON(ctx, c.baseURL+"/rate_limit", &rl)
	if err != nil {
		res.Status = domain.CheckFailed
		res.Surfaces = append(res.Surfaces, domain.SurfaceCheck{
			Surface: "api_reachability",
			Status:  domain.CheckFailed,
			Detail:  err.Error(),
		})
		return res
	}

	if c.token == "" {
		res.Identity = "unauthenticated"
		res.Status = domain.CheckDegraded
		res.Surfaces = append(res.Surfaces, domain.SurfaceCheck{
			Surface: "authentication",
			Status:  domain.CheckDegraded,
			Detail:  fmt.Sprintf("anonymous (rate limit %d/%d); private repos, ruleset bypasses, and classic branch protection will be unverified", rl.Resources.Core.Remaining, rl.Resources.Core.Limit),
		})
	} else {
		var user struct {
			Login string `json:"login"`
		}
		if _, uErr := c.getJSON(ctx, c.baseURL+"/user", &user); uErr == nil && user.Login != "" {
			res.Identity = user.Login
		} else {
			res.Identity = "installation-or-fine-grained-token"
		}
		scopes := strings.TrimSpace(hdr.Get("X-OAuth-Scopes"))
		detail := fmt.Sprintf("authenticated (rate limit %d/%d)", rl.Resources.Core.Remaining, rl.Resources.Core.Limit)
		if scopes != "" {
			detail += " · scopes: " + scopes
		}
		res.Surfaces = append(res.Surfaces, domain.SurfaceCheck{
			Surface: "authentication",
			Status:  domain.CheckOK,
			Detail:  detail,
		})
	}

	if sampleOrg != "" {
		var subTmpl domain.OIDCSubjectCustomization
		_, sErr := c.getJSON(ctx, fmt.Sprintf("%s/orgs/%s/actions/oidc/customization/sub", c.baseURL, sampleOrg), &subTmpl)
		if sErr == nil {
			res.Surfaces = append(res.Surfaces, domain.SurfaceCheck{
				Surface: "org_oidc_customization (" + sampleOrg + ")",
				Status:  domain.CheckOK,
				Detail:  "readable",
			})
		} else {
			res.Status = degradeStatus(res.Status)
			res.Surfaces = append(res.Surfaces, domain.SurfaceCheck{
				Surface: "org_oidc_customization (" + sampleOrg + ")",
				Status:  domain.CheckDegraded,
				Detail:  sErr.Error(),
			})
		}
	}

	if sampleRepo != "" {
		var repoMeta struct {
			DefaultBranch string `json:"default_branch"`
		}
		if _, rErr := c.getJSON(ctx, fmt.Sprintf("%s/repos/%s", c.baseURL, sampleRepo), &repoMeta); rErr != nil {
			res.Status = degradeStatus(res.Status)
			res.Surfaces = append(res.Surfaces, domain.SurfaceCheck{
				Surface: "repository (" + sampleRepo + ")",
				Status:  domain.CheckDegraded,
				Detail:  rErr.Error(),
			})
		} else {
			br := repoMeta.DefaultBranch
			if br == "" {
				br = "main"
			}
			rsInfo := c.inspectRepoRulesets(ctx, sampleRepo, br)
			protEv := c.probeBranchProtection(ctx, sampleRepo, br, rsInfo)
			if protEv.IsVerified() {
				res.Surfaces = append(res.Surfaces, domain.SurfaceCheck{
					Surface: "branch_governance (" + sampleRepo + ")",
					Status:  domain.CheckOK,
					Detail:  fmt.Sprintf("provable via %s", protEv.Source),
				})
			} else {
				res.Status = degradeStatus(res.Status)
				res.Surfaces = append(res.Surfaces, domain.SurfaceCheck{
					Surface: "branch_governance (" + sampleRepo + ")",
					Status:  domain.CheckDegraded,
					Detail:  protEv.Reason,
				})
			}
		}
	}
	return res
}

func degradeStatus(cur domain.CheckStatus) domain.CheckStatus {
	if cur == domain.CheckFailed {
		return cur
	}
	return domain.CheckDegraded
}

type ownerVisibility struct {
	missing        bool
	isOrg          bool
	seesPrivate    bool
	personalViewer string
}

// Collect queries GitHub's REST API for all entities in plan (optionally
// enumerating all repositories in plan.Orgs when enumerateOrgRepos is true).
func (c *Collector) Collect(ctx context.Context, plan resolver.GitHubTargetPlan, enumerateOrgRepos bool) (domain.GitHubSnapshot, error) {
	snap := domain.GitHubSnapshot{
		SchemaVersion: domain.VCSBundleSchemaV1,
		CapturedAt:    time.Now().UTC(),
		Orgs:          make(map[string]domain.Evidence[domain.OrgGovernance]),
		Repos:         make(map[string]domain.Evidence[domain.RepoGovernance]),
	}

	var authedLogin string
	if c.token != "" {
		var u struct {
			Login string `json:"login"`
		}
		if _, err := c.getJSON(ctx, c.baseURL+"/user", &u); err == nil {
			authedLogin = u.Login
		}
	}

	// Resolve numeric `repository_id`-only selectors (`GET /repositories/{id}`)
	// so policies pinned exclusively by immutable repository_id work in live scans.
	for _, repoID := range plan.RepoIDs {
		var byID struct {
			ID       int64  `json:"id"`
			FullName string `json:"full_name"`
			Owner    struct {
				Login string `json:"login"`
			} `json:"owner"`
		}
		_, idErr := c.getJSON(ctx, fmt.Sprintf("%s/repositories/%d", c.baseURL, repoID), &byID)
		if idErr != nil {
			idKey := fmt.Sprintf("repo_id:%d", repoID)
			snap.Repos[idKey] = domain.Unverified[domain.RepoGovernance](
				fmt.Sprintf("unable to resolve GitHub repository_id %d: %v", repoID, idErr))
			continue
		}
		if byID.FullName != "" {
			repoKey := plan.AddRepo(byID.FullName)
			for _, envName := range plan.RepoIDEnvironments[repoID] {
				if !slices.Contains(plan.RepoEnvironments[repoKey], envName) {
					plan.RepoEnvironments[repoKey] = append(plan.RepoEnvironments[repoKey], envName)
				}
			}
			for _, brName := range plan.RepoIDBranches[repoID] {
				if !slices.Contains(plan.RepoBranches[repoKey], brName) {
					plan.RepoBranches[repoKey] = append(plan.RepoBranches[repoKey], brName)
				}
			}
			for _, tgName := range plan.RepoIDTags[repoID] {
				if !slices.Contains(plan.RepoTags[repoKey], tgName) {
					plan.RepoTags[repoKey] = append(plan.RepoTags[repoKey], tgName)
				}
			}
		}
	}

	ownerMeta := make(map[string]ownerVisibility)
	for _, owner := range plan.Orgs {
		key := strings.ToLower(owner)
		orgEv, vis := c.collectOwner(ctx, owner, authedLogin)
		snap.Orgs[key] = orgEv
		ownerMeta[key] = vis

		if enumerateOrgRepos && !vis.missing {
			repos, err := c.listOwnerRepos(ctx, owner, vis.isOrg)
			if err != nil {
				return snap, err
			}
			for _, r := range repos {
				plan.AddRepo(r)
			}
		}
	}

	type repoJob struct {
		fullName string
	}
	jobs := make(chan repoJob, len(plan.Repos))
	for _, r := range plan.Repos {
		jobs <- repoJob{fullName: r}
	}
	close(jobs)

	var mu sync.Mutex
	var wg sync.WaitGroup
	workers := min(c.concurrency, max(1, len(plan.Repos)))

	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for job := range jobs {
				if ctx.Err() != nil {
					return
				}
				repoKey := strings.ToLower(job.fullName)
				parts := strings.SplitN(job.fullName, "/", 2)
				ownerKey := strings.ToLower(parts[0])
				ev := c.collectRepo(ctx, job.fullName, repoKey, ownerMeta[ownerKey], plan)
				mu.Lock()
				snap.Repos[repoKey] = ev
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if ctx.Err() != nil {
		return snap, ctx.Err()
	}
	return snap, nil
}

func (c *Collector) collectOwner(ctx context.Context, owner, authedLogin string) (domain.Evidence[domain.OrgGovernance], ownerVisibility) {
	var userObj struct {
		Login string `json:"login"`
		ID    int64  `json:"id"`
		Type  string `json:"type"` // "Organization" or "User"
	}
	_, err := c.getJSON(ctx, fmt.Sprintf("%s/users/%s", c.baseURL, url.PathEscape(owner)), &userObj)
	if err != nil {
		var apiErr *httpx.APIError
		if errors.As(err, &apiErr) && apiErr.IsNotFound() {
			return domain.Missing[domain.OrgGovernance]("HTTP 404: GitHub owner account does not exist"), ownerVisibility{missing: true}
		}
		return domain.Unverified[domain.OrgGovernance](err.Error()), ownerVisibility{}
	}

	if !strings.EqualFold(userObj.Type, "Organization") {
		seesPriv := authedLogin != "" && strings.EqualFold(authedLogin, userObj.Login)
		return domain.Verified(domain.OrgGovernance{
			Login:               userObj.Login,
			ID:                  userObj.ID,
			OIDCSubjectTemplate: domain.Verified(domain.OIDCSubjectCustomization{UseDefault: true}),
		}), ownerVisibility{isOrg: false, seesPrivate: seesPriv, personalViewer: authedLogin}
	}

	vis := ownerVisibility{isOrg: true}
	var orgObj struct {
		Login             string `json:"login"`
		ID                int64  `json:"id"`
		TotalPrivateRepos *int   `json:"total_private_repos"`
	}
	if _, oErr := c.getJSON(ctx, fmt.Sprintf("%s/orgs/%s", c.baseURL, url.PathEscape(owner)), &orgObj); oErr == nil {
		vis.seesPrivate = orgObj.TotalPrivateRepos != nil
	}

	orgGov := domain.OrgGovernance{
		Login:                  userObj.Login,
		ID:                     userObj.ID,
		CustomPropertiesSchema: make(map[string]domain.Evidence[domain.CustomPropertySchema]),
	}

	// Org OIDC `sub` customization
	var orgSub domain.OIDCSubjectCustomization
	if _, sErr := c.getJSON(ctx, fmt.Sprintf("%s/orgs/%s/actions/oidc/customization/sub", c.baseURL, url.PathEscape(owner)), &orgSub); sErr == nil {
		orgGov.OIDCSubjectTemplate = domain.Verified(orgSub)
	} else {
		var apiErr *httpx.APIError
		if errors.As(sErr, &apiErr) && apiErr.IsNotFound() {
			orgGov.OIDCSubjectTemplate = domain.Verified(domain.OIDCSubjectCustomization{UseDefault: true})
		} else {
			orgGov.OIDCSubjectTemplate = domain.Unverified[domain.OIDCSubjectCustomization](sErr.Error())
		}
	}

	// Organization Repository Custom Properties schema
	var rawProps []struct {
		PropertyName     string `json:"property_name"`
		ValueType        string `json:"value_type"`
		DefaultValue     any    `json:"default_value"`
		ValuesEditableBy string `json:"values_editable_by"`
	}
	if _, pErr := c.getJSON(ctx, fmt.Sprintf("%s/orgs/%s/properties/schema", c.baseURL, url.PathEscape(owner)), &rawProps); pErr == nil {
		for _, p := range rawProps {
			editPol := domain.EditableByOrgActors
			if p.ValuesEditableBy == string(domain.EditableByOrgAndRepoActors) {
				editPol = domain.EditableByOrgAndRepoActors
			}
			defVal := ""
			if p.DefaultValue != nil {
				defVal = fmt.Sprint(p.DefaultValue)
			}
			orgGov.CustomPropertiesSchema[p.PropertyName] = domain.Verified(domain.CustomPropertySchema{
				PropertyName:     p.PropertyName,
				ValueType:        p.ValueType,
				DefaultValue:     defVal,
				ValuesEditableBy: editPol,
			})
		}
	}

	return domain.Verified(orgGov), vis
}

func (c *Collector) listOwnerRepos(ctx context.Context, owner string, isOrg bool) ([]string, error) {
	var all []string
	for page := 1; page <= maxOwnerRepoPages; page++ {
		var endpoint string
		if isOrg {
			endpoint = fmt.Sprintf("%s/orgs/%s/repos?type=all&per_page=100&page=%d", c.baseURL, url.PathEscape(owner), page)
		} else {
			endpoint = fmt.Sprintf("%s/users/%s/repos?type=owner&per_page=100&page=%d", c.baseURL, url.PathEscape(owner), page)
		}
		var items []struct {
			FullName string `json:"full_name"`
		}
		if _, err := c.getJSON(ctx, endpoint, &items); err != nil {
			return all, fmt.Errorf("list repositories for %s (page %d): %w", owner, page, err)
		}
		for _, it := range items {
			if it.FullName != "" {
				all = append(all, it.FullName)
			}
		}
		if len(items) < 100 {
			return all, nil
		}
	}
	return all, fmt.Errorf("organization %s exceeds %d repositories pagination safety limit; target specific repositories via --from-cloud-bundle or --repo", owner, maxOwnerRepoPages*100)
}

func (c *Collector) collectRepo(
	ctx context.Context,
	fullName string,
	repoKey string,
	vis ownerVisibility,
	plan resolver.GitHubTargetPlan,
) domain.Evidence[domain.RepoGovernance] {
	if vis.missing {
		return domain.Missing[domain.RepoGovernance]("GitHub owner account does not exist")
	}

	var rawRepo struct {
		ID            int64     `json:"id"`
		Name          string    `json:"name"`
		FullName      string    `json:"full_name"`
		Private       bool      `json:"private"`
		Archived      bool      `json:"archived"`
		AllowForking  bool      `json:"allow_forking"`
		DefaultBranch string    `json:"default_branch"`
		CreatedAt     time.Time `json:"created_at"`
		Owner         struct {
			Login string `json:"login"`
			ID    int64  `json:"id"`
		} `json:"owner"`
	}
	_, err := c.getJSON(ctx, fmt.Sprintf("%s/repos/%s", c.baseURL, fullName), &rawRepo)
	if err != nil {
		var apiErr *httpx.APIError
		if errors.As(err, &apiErr) {
			if apiErr.IsNotFound() {
				if c.token != "" && vis.seesPrivate {
					return domain.Missing[domain.RepoGovernance]("HTTP 404: repository does not exist")
				}
				return domain.Unverified[domain.RepoGovernance](
					"HTTP 404 on repository without org private-repo visibility; cannot distinguish deleted repo from inaccessible private repo")
			}
			if apiErr.IsPermissionDenied() {
				return domain.Unverified[domain.RepoGovernance](apiErr.Error())
			}
		}
		return domain.Unverified[domain.RepoGovernance](err.Error())
	}

	defBranch := rawRepo.DefaultBranch
	if defBranch == "" {
		defBranch = "main"
	}

	rg := domain.RepoGovernance{
		Owner:         rawRepo.Owner.Login,
		Name:          rawRepo.Name,
		FullName:      rawRepo.FullName,
		ID:            rawRepo.ID,
		OwnerID:       rawRepo.Owner.ID,
		Private:       rawRepo.Private,
		Archived:      rawRepo.Archived,
		AllowForking:  rawRepo.AllowForking,
		DefaultBranch: defBranch,
		CreatedAt:     rawRepo.CreatedAt,
		Branches:      make(map[string]domain.Evidence[domain.RefProtection]),
		Tags:          make(map[string]domain.Evidence[domain.RefProtection]),
		Environments:  make(map[string]domain.Evidence[domain.EnvironmentConfig]),
	}

	// 1. Repo OIDC subject customization
	var repoSub domain.OIDCSubjectCustomization
	if _, sErr := c.getJSON(ctx, fmt.Sprintf("%s/repos/%s/actions/oidc/customization/sub", c.baseURL, fullName), &repoSub); sErr == nil {
		rg.OIDCSubjectTemplate = domain.Verified(repoSub)
	} else {
		var apiErr *httpx.APIError
		if errors.As(sErr, &apiErr) && apiErr.IsNotFound() {
			rg.OIDCSubjectTemplate = domain.Verified(domain.OIDCSubjectCustomization{UseDefault: true})
		} else {
			rg.OIDCSubjectTemplate = domain.Unverified[domain.OIDCSubjectCustomization](sErr.Error())
		}
	}

	// 2. Repo Custom Property values
	var propVals []struct {
		PropertyName string `json:"property_name"`
		Value        any    `json:"value"`
	}
	if _, pErr := c.getJSON(ctx, fmt.Sprintf("%s/repos/%s/properties/values", c.baseURL, fullName), &propVals); pErr == nil {
		m := make(map[string]string, len(propVals))
		for _, pv := range propVals {
			if pv.Value != nil {
				m[pv.PropertyName] = fmt.Sprint(pv.Value)
			}
		}
		rg.CustomProperties = domain.Verified(m)
	} else {
		var apiErr *httpx.APIError
		if errors.As(pErr, &apiErr) && apiErr.IsNotFound() {
			rg.CustomProperties = domain.Verified(map[string]string{})
		} else {
			rg.CustomProperties = domain.Unverified[map[string]string](pErr.Error())
		}
	}

	// 3. Environments (paginated discovery + explicit probe of referenced environments)
	branchesToProbe := []string{defBranch}
	for _, b := range plan.RepoBranches[repoKey] {
		if !slices.Contains(branchesToProbe, b) {
			branchesToProbe = append(branchesToProbe, b)
		}
	}

	needsAllProtectedBranches := c.collectEnvironments(ctx, fullName, plan.RepoEnvironments[repoKey], &rg, &branchesToProbe)
	if needsAllProtectedBranches {
		c.collectProtectedBranchNames(ctx, fullName, &rg, &branchesToProbe)
	}

	// 4. Rulesets & Branch/Tag protections
	rsInfo := c.inspectRepoRulesets(ctx, fullName, defBranch)
	rg.BranchPatterns = rsInfo.branchPatterns
	rg.TagPatterns = rsInfo.tagPatterns

	for _, br := range branchesToProbe {
		rg.Branches[br] = c.probeBranchProtection(ctx, fullName, br, rsInfo)
	}

	// 5. Targeted Workflow YAML inspection (public repos or pinned job_workflow_ref)
	if !rg.Private || plan.RepoNeedsWorkflow[repoKey] {
		rg.Workflows = c.probeWorkflows(ctx, fullName)
	} else {
		rg.Workflows = domain.Verified([]domain.WorkflowSignal{})
	}

	return domain.Verified(rg)
}

type rawGHGenEnv struct {
	Name            string `json:"name"`
	ProtectionRules []struct {
		Type              string `json:"type"`
		PreventSelfReview bool   `json:"prevent_self_review"`
		Reviewers         []any  `json:"reviewers"`
	} `json:"protection_rules"`
	DeploymentBranchPolicy *struct {
		ProtectedBranches    bool `json:"protected_branches"`
		CustomBranchPolicies bool `json:"custom_branch_policies"`
	} `json:"deployment_branch_policy"`
}

func (c *Collector) collectEnvironments(
	ctx context.Context,
	fullName string,
	wantedEnvs []string,
	rg *domain.RepoGovernance,
	branchesToProbe *[]string,
) bool {
	listOK := true
	seen := make(map[string]bool)
	needsAllProtectedBranches := false

	for page := 1; page <= 20; page++ {
		var envListResp struct {
			Environments []rawGHGenEnv `json:"environments"`
		}
		u := fmt.Sprintf("%s/repos/%s/environments?per_page=100&page=%d", c.baseURL, fullName, page)
		if _, err := c.getJSON(ctx, u, &envListResp); err != nil {
			listOK = false
			break
		}
		for _, raw := range envListResp.Environments {
			ev, usesProtected := c.parseEnvConfig(ctx, fullName, raw, branchesToProbe)
			if usesProtected {
				needsAllProtectedBranches = true
			}
			rg.Environments[raw.Name] = ev
			seen[raw.Name] = true
		}
		if len(envListResp.Environments) < 100 {
			break
		}
	}

	for _, envName := range wantedEnvs {
		if seen[envName] {
			continue
		}
		var single rawGHGenEnv
		_, err := c.getJSON(ctx, fmt.Sprintf("%s/repos/%s/environments/%s", c.baseURL, fullName, url.PathEscape(envName)), &single)
		if err == nil {
			ev, usesProtected := c.parseEnvConfig(ctx, fullName, single, branchesToProbe)
			if usesProtected {
				needsAllProtectedBranches = true
			}
			rg.Environments[envName] = ev
			continue
		}
		var apiErr *httpx.APIError
		if errors.As(err, &apiErr) {
			if apiErr.IsNotFound() && listOK {
				rg.Environments[envName] = domain.Missing[domain.EnvironmentConfig]("HTTP 404: environment does not exist")
				continue
			}
			rg.Environments[envName] = domain.Unverified[domain.EnvironmentConfig](apiErr.Error())
			continue
		}
		rg.Environments[envName] = domain.Unverified[domain.EnvironmentConfig](err.Error())
	}
	return needsAllProtectedBranches
}

func (c *Collector) parseEnvConfig(
	ctx context.Context,
	fullName string,
	raw rawGHGenEnv,
	branchesToProbe *[]string,
) (domain.Evidence[domain.EnvironmentConfig], bool) {
	cfg := domain.EnvironmentConfig{
		Name:             raw.Name,
		BranchPolicyMode: domain.EnvBranchPolicyAllBranches,
	}
	for _, pr := range raw.ProtectionRules {
		if pr.Type == "required_reviewers" {
			cfg.RequiredReviewersCount += len(pr.Reviewers)
			cfg.PreventSelfReview = cfg.PreventSelfReview || pr.PreventSelfReview
		}
	}
	usesProtectedBranches := false
	if raw.DeploymentBranchPolicy != nil {
		switch {
		case raw.DeploymentBranchPolicy.ProtectedBranches:
			cfg.BranchPolicyMode = domain.EnvBranchPolicyProtectedBranches
			usesProtectedBranches = true
		case raw.DeploymentBranchPolicy.CustomBranchPolicies:
			cfg.BranchPolicyMode = domain.EnvBranchPolicyCustomPatterns
			for page := 1; page <= 10; page++ {
				var bpResp struct {
					BranchPolicies []struct {
						Name string `json:"name"`
						Type string `json:"type"` // "branch" or "tag"
					} `json:"branch_policies"`
				}
				bpURL := fmt.Sprintf("%s/repos/%s/environments/%s/deployment-branch-policies?per_page=100&page=%d",
					c.baseURL, fullName, url.PathEscape(raw.Name), page)
				if _, err := c.getJSON(ctx, bpURL, &bpResp); err != nil {
					return domain.Unverified[domain.EnvironmentConfig](
						fmt.Sprintf("unable to read deployment-branch-policies on environment %q (%s): %v", raw.Name, fullName, err)), false
				}
				for _, bp := range bpResp.BranchPolicies {
					refType := bp.Type
					if refType == "" {
						refType = "branch"
					}
					cfg.CustomBranchPolicies = append(cfg.CustomBranchPolicies, domain.DeploymentRefPattern{
						Pattern: bp.Name,
						RefType: refType,
					})
					if refType == "branch" {
						probeName := bp.Name
						if strings.ContainsAny(probeName, "*?") {
							probeName = strings.NewReplacer("**", "sub/probe", "*", "probe", "?", "1").Replace(probeName)
						}
						if !slices.Contains(*branchesToProbe, probeName) {
							*branchesToProbe = append(*branchesToProbe, probeName)
						}
					}
				}
				if len(bpResp.BranchPolicies) < 100 {
					break
				}
			}
		}
	}
	return domain.Verified(cfg), usesProtectedBranches
}

func (c *Collector) collectProtectedBranchNames(
	ctx context.Context,
	fullName string,
	rg *domain.RepoGovernance,
	branchesToProbe *[]string,
) {
	for page := 1; page <= 20; page++ {
		var batch []struct {
			Name string `json:"name"`
		}
		u := fmt.Sprintf("%s/repos/%s/branches?protected=true&per_page=100&page=%d", c.baseURL, fullName, page)
		if _, err := c.getJSON(ctx, u, &batch); err != nil {
			rg.ProtectedBranchesUnverifiedReason = fmt.Sprintf("unable to enumerate protected branches on %s to verify environment protected_branches policy: %v", fullName, err)
			return
		}
		for _, br := range batch {
			if br.Name != "" && !slices.Contains(*branchesToProbe, br.Name) {
				*branchesToProbe = append(*branchesToProbe, br.Name)
			}
		}
		if len(batch) < 100 {
			return
		}
	}
}
