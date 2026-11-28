package githubprovider

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/alephnull-sh/paperlock/internal/domain"
	"github.com/alephnull-sh/paperlock/internal/httpx"
	githuboidc "github.com/alephnull-sh/paperlock/internal/oidc/github"
)

type ghRuleEntry struct {
	Type       string `json:"type"`
	RulesetID  int64  `json:"ruleset_id"`
	Parameters struct {
		RequiredApprovingReviewCount int  `json:"required_approving_review_count"`
		DismissStaleReviewsOnPush    bool `json:"dismiss_stale_reviews_on_push"`
		RequireCodeOwnerReview       bool `json:"require_code_owner_review"`
		RequireLastPushApproval      bool `json:"require_last_push_approval"`
	} `json:"parameters"`
}

type ghRulesetSummary struct {
	ID          int64  `json:"id"`
	Name        string `json:"name"`
	Target      string `json:"target"`      // "branch" or "tag"
	Enforcement string `json:"enforcement"` // "active", "evaluate", "disabled"
}

type ghRulesetDetail struct {
	ID           int64  `json:"id"`
	Target       string `json:"target"`
	Enforcement  string `json:"enforcement"`
	BypassActors []struct {
		ActorID    int64  `json:"actor_id"`
		ActorType  string `json:"actor_type"`  // "RepositoryRole", "OrganizationAdmin", "Team", "Integration"
		BypassMode string `json:"bypass_mode"` // "always", "pull_request"
	} `json:"bypass_actors"`
	Conditions struct {
		RefName struct {
			Include []string `json:"include"`
			Exclude []string `json:"exclude"`
		} `json:"ref_name"`
	} `json:"conditions"`
	Rules []ghRuleEntry `json:"rules"`
}

// inspectRepoRulesets fetches active branch/tag rulesets to detect write-actor
// bypasses and extract wildcard tag/branch pattern protections.
func (c *Collector) inspectRepoRulesets(ctx context.Context, fullName, defaultBranch string) (
	rulesetBypass map[int64]bool,
	branchPatterns []domain.PatternRefProtection,
	tagPatterns []domain.PatternRefProtection,
) {
	rulesetBypass = make(map[int64]bool)
	u := fmt.Sprintf("%s/repos/%s/rulesets?includes_parents=true&per_page=100", c.baseURL, fullName)
	var summaries []ghRulesetSummary
	if _, err := c.getJSON(ctx, u, &summaries); err != nil {
		return rulesetBypass, nil, nil
	}

	for _, rs := range summaries {
		if rs.Enforcement != "active" {
			continue
		}
		detailURL := fmt.Sprintf("%s/repos/%s/rulesets/%d", c.baseURL, fullName, rs.ID)
		var detail ghRulesetDetail
		if _, err := c.getJSON(ctx, detailURL, &detail); err != nil {
			continue
		}
		if detail.Enforcement != "active" {
			continue
		}

		allowsWriteBypass := false
		for _, ba := range detail.BypassActors {
			if ba.BypassMode == "always" && ba.ActorType == "RepositoryRole" && (ba.ActorID == 2 || ba.ActorID == 4) {
				// GitHub RepositoryRole IDs: 2 = Maintain, 4 = Write
				allowsWriteBypass = true
			}
		}
		rulesetBypass[detail.ID] = allowsWriteBypass

		prot := rulesSliceToProtection(detail.Rules, allowsWriteBypass, len(detail.BypassActors))
		for _, inc := range detail.Conditions.RefName.Include {
			switch detail.Target {
			case "tag":
				pat := normalizeRulesetRefPattern(inc, "refs/tags/", defaultBranch)
				if pat != "" {
					tagPatterns = append(tagPatterns, domain.PatternRefProtection{
						Pattern:    pat,
						Protection: prot,
					})
				}
			case "branch":
				pat := normalizeRulesetRefPattern(inc, "refs/heads/", defaultBranch)
				if pat != "" && strings.ContainsAny(pat, "*?") {
					branchPatterns = append(branchPatterns, domain.PatternRefProtection{
						Pattern:    pat,
						Protection: prot,
					})
				}
			}
		}
	}
	return rulesetBypass, branchPatterns, tagPatterns
}

func normalizeRulesetRefPattern(inc, prefix, defaultBranch string) string {
	switch inc {
	case "~DEFAULT_BRANCH":
		return defaultBranch
	case "~ALL":
		return "*"
	default:
		return strings.TrimPrefix(inc, prefix)
	}
}

func rulesSliceToProtection(rules []ghRuleEntry, allowsWriteBypass bool, bypassCount int) domain.RefProtection {
	var p domain.RefProtection
	if len(rules) == 0 {
		return p
	}
	p.Protected = true
	p.AllowsUnreviewedWriteBypass = allowsWriteBypass
	p.BypassActorCount = bypassCount

	for _, r := range rules {
		switch r.Type {
		case "pull_request":
			p.RequiresPullRequest = true
			if r.Parameters.RequiredApprovingReviewCount > p.RequiredApprovingReviews {
				p.RequiredApprovingReviews = r.Parameters.RequiredApprovingReviewCount
			}
			p.DismissesStaleReviews = p.DismissesStaleReviews || r.Parameters.DismissStaleReviewsOnPush
			p.RequiresCodeOwnerReviews = p.RequiresCodeOwnerReviews || r.Parameters.RequireCodeOwnerReview
			p.RequiresLastPushApproval = p.RequiresLastPushApproval || r.Parameters.RequireLastPushApproval
		case "non_fast_forward":
			p.BlocksForcePushes = true
		case "deletion":
			p.BlocksDeletions = true
		case "creation":
			p.RestrictsCreations = true
		case "update":
			// Restricting updates on tags prevents moving tags
			p.RestrictsCreations = true
			p.BlocksForcePushes = true
		}
	}
	return p
}

// probeBranchProtection uses token-smart probing:
//  1. Evaluates Repository Rulesets (`/rules/branches/{branch}`), readable with ordinary repo read.
//  2. If rulesets already prove >= 1 independent PR review with no write bypass, returns Verified immediately.
//  3. Otherwise probes classic `/branches/{branch}/protection` (`Administration: read`), distinguishing
//     "Branch not protected" (404 -> Verified unprotected) from 401/403 (Unverified).
func (c *Collector) probeBranchProtection(
	ctx context.Context,
	fullName string,
	branch string,
	rulesetBypass map[int64]bool,
) domain.Evidence[domain.RefProtection] {
	escapedBranch := url.PathEscape(branch)
	rulesURL := fmt.Sprintf("%s/repos/%s/rules/branches/%s", c.baseURL, fullName, escapedBranch)

	var activeRules []ghRuleEntry
	_, rulesErr := c.getJSON(ctx, rulesURL, &activeRules)

	var rulesProt domain.RefProtection
	if rulesErr == nil && len(activeRules) > 0 {
		writeBypass := false
		for _, r := range activeRules {
			if rulesetBypass[r.RulesetID] {
				writeBypass = true
			}
		}
		rulesProt = rulesSliceToProtection(activeRules, writeBypass, 0)
		if rulesProt.EnforcesIndependentReview() {
			return domain.VerifiedFrom(rulesProt, "rulesets")
		}
	}

	// Probe classic branch protection
	classicURL := fmt.Sprintf("%s/repos/%s/branches/%s/protection", c.baseURL, fullName, escapedBranch)
	var classic struct {
		RequiredPullRequestReviews *struct {
			DismissStaleReviews          bool `json:"dismiss_stale_reviews"`
			RequireCodeOwnerReviews      bool `json:"require_code_owner_reviews"`
			RequiredApprovingReviewCount int  `json:"required_approving_review_count"`
			RequireLastPushApproval      bool `json:"require_last_push_approval"`
			BypassPullRequestAllowances  *struct {
				Users []any `json:"users"`
				Teams []any `json:"teams"`
				Apps  []any `json:"apps"`
			} `json:"bypass_pull_request_allowances"`
		} `json:"required_pull_request_reviews"`
		AllowForcePushes *struct {
			Enabled bool `json:"enabled"`
		} `json:"allow_force_pushes"`
		AllowDeletions *struct {
			Enabled bool `json:"enabled"`
		} `json:"allow_deletions"`
	}

	_, classicErr := c.getJSON(ctx, classicURL, &classic)
	if classicErr != nil {
		var apiErr *httpx.APIError
		if errors.As(classicErr, &apiErr) {
			if apiErr.StatusCode == http.StatusNotFound && strings.Contains(strings.ToLower(apiErr.Message), "branch not protected") {
				// Positive confirmation that classic protection is disabled!
				return domain.VerifiedFrom(rulesProt, "branch_protection")
			}
			if apiErr.IsPermissionDenied() || apiErr.StatusCode == http.StatusNotFound {
				return domain.Unverified[domain.RefProtection](
					fmt.Sprintf("classic branch protection unreadable on %s (%s); grant Administration: read or migrate to Repository Rulesets", fullName, apiErr.Message))
			}
		}
		return domain.Unverified[domain.RefProtection](classicErr.Error())
	}

	merged := rulesProt
	merged.Protected = true
	if classic.RequiredPullRequestReviews != nil {
		merged.RequiresPullRequest = true
		if classic.RequiredPullRequestReviews.RequiredApprovingReviewCount > merged.RequiredApprovingReviews {
			merged.RequiredApprovingReviews = classic.RequiredPullRequestReviews.RequiredApprovingReviewCount
		}
		merged.DismissesStaleReviews = merged.DismissesStaleReviews || classic.RequiredPullRequestReviews.DismissStaleReviews
		merged.RequiresCodeOwnerReviews = merged.RequiresCodeOwnerReviews || classic.RequiredPullRequestReviews.RequireCodeOwnerReviews
		merged.RequiresLastPushApproval = merged.RequiresLastPushApproval || classic.RequiredPullRequestReviews.RequireLastPushApproval
		if bpa := classic.RequiredPullRequestReviews.BypassPullRequestAllowances; bpa != nil {
			totalBypass := len(bpa.Users) + len(bpa.Teams) + len(bpa.Apps)
			merged.BypassActorCount += totalBypass
		}
	}
	if classic.AllowForcePushes != nil && !classic.AllowForcePushes.Enabled {
		merged.BlocksForcePushes = true
	}
	if classic.AllowDeletions != nil && !classic.AllowDeletions.Enabled {
		merged.BlocksDeletions = true
	}
	return domain.VerifiedFrom(merged, "branch_protection")
}

func (c *Collector) probeWorkflows(ctx context.Context, fullName string) domain.Evidence[[]domain.WorkflowSignal] {
	dirURL := fmt.Sprintf("%s/repos/%s/contents/.github/workflows", c.baseURL, fullName)
	var entries []struct {
		Name string `json:"name"`
		Path string `json:"path"`
		Type string `json:"type"`
	}
	_, err := c.getJSON(ctx, dirURL, &entries)
	if err != nil {
		var apiErr *httpx.APIError
		if errors.As(err, &apiErr) {
			if apiErr.IsNotFound() {
				return domain.Verified([]domain.WorkflowSignal{})
			}
			if apiErr.IsPermissionDenied() {
				return domain.Unverified[[]domain.WorkflowSignal]("unable to read .github/workflows (" + apiErr.Message + ")")
			}
		}
		return domain.Unverified[[]domain.WorkflowSignal](err.Error())
	}

	var signals []domain.WorkflowSignal
	for _, entry := range entries {
		if entry.Type != "file" {
			continue
		}
		lower := strings.ToLower(entry.Name)
		if !strings.HasSuffix(lower, ".yml") && !strings.HasSuffix(lower, ".yaml") {
			continue
		}
		fileURL := fmt.Sprintf("%s/repos/%s/contents/%s", c.baseURL, fullName, entry.Path)
		var fileObj struct {
			Content  string `json:"content"`
			Encoding string `json:"encoding"`
		}
		if _, err := c.getJSON(ctx, fileURL, &fileObj); err != nil {
			continue
		}
		if fileObj.Encoding != "base64" {
			continue
		}
		decoded, err := base64.StdEncoding.DecodeString(strings.ReplaceAll(fileObj.Content, "\n", ""))
		if err != nil {
			continue
		}
		sig, err := githuboidc.ParseWorkflowYAML(entry.Path, decoded)
		if err == nil {
			signals = append(signals, sig)
		}
	}
	return domain.Verified(signals)
}
