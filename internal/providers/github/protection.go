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

type ghBypassActor struct {
	ActorID    int64  `json:"actor_id"`
	ActorType  string `json:"actor_type"`  // "RepositoryRole", "OrganizationAdmin", "Team", "Integration", "DeployKey"
	BypassMode string `json:"bypass_mode"` // "always", "pull_request", "exempt"
}

type ghRulesetDetail struct {
	ID           int64            `json:"id"`
	Name         string           `json:"name"`
	Target       string           `json:"target"`
	Enforcement  string           `json:"enforcement"`
	BypassActors *[]ghBypassActor `json:"bypass_actors"`
	Conditions   struct {
		RefName struct {
			Include []string `json:"include"`
			Exclude []string `json:"exclude"`
		} `json:"ref_name"`
	} `json:"conditions"`
	Rules []ghRuleEntry `json:"rules"`
}

type rulesetMeta struct {
	verified          bool
	unverifiedReason  string
	allowsWriteBypass bool
	bypassReason      string
	bypassCount       int
}

type repoRulesetInspection struct {
	listErrReason  string
	byID           map[int64]rulesetMeta
	branchPatterns []domain.PatternRefProtection
	tagPatterns    []domain.PatternRefProtection
}

// inspectRepoRulesets fetches active branch/tag rulesets across pages, verifies
// bypass_actors visibility (failing closed to unverified if omitted or 403), and
// extracts wildcard tag/branch pattern protections with exclude conditions.
func (c *Collector) inspectRepoRulesets(ctx context.Context, fullName, defaultBranch string) repoRulesetInspection {
	out := repoRulesetInspection{
		byID: make(map[int64]rulesetMeta),
	}

	var summaries []ghRulesetSummary
	for page := 1; page <= 20; page++ {
		u := fmt.Sprintf("%s/repos/%s/rulesets?includes_parents=true&per_page=100&page=%d", c.baseURL, fullName, page)
		var batch []ghRulesetSummary
		if _, err := c.getJSON(ctx, u, &batch); err != nil {
			out.listErrReason = fmt.Sprintf("unable to list repository rulesets on %s: %v", fullName, err)
			return out
		}
		summaries = append(summaries, batch...)
		if len(batch) < 100 {
			break
		}
	}

	for _, rs := range summaries {
		if rs.Enforcement != "active" {
			continue
		}
		detailURL := fmt.Sprintf("%s/repos/%s/rulesets/%d?includes_parents=true", c.baseURL, fullName, rs.ID)
		var detail ghRulesetDetail
		if _, err := c.getJSON(ctx, detailURL, &detail); err != nil {
			reason := fmt.Sprintf("ruleset %d (%s) detail unreadable on %s (%v); grant Administration: read to verify bypass_actors", rs.ID, rs.Name, fullName, err)
			out.byID[rs.ID] = rulesetMeta{
				verified:         false,
				unverifiedReason: reason,
			}
			continue
		}
		if detail.Enforcement != "active" {
			continue
		}

		// When queried with a token lacking Administration: read, GitHub omits `bypass_actors`
		// from the ruleset payload. Never assume nil == zero bypass actors!
		if detail.BypassActors == nil {
			reason := fmt.Sprintf("ruleset %d (%s) on %s omitted bypass_actors; grant Administration: read to verify ruleset bypass actors", detail.ID, firstLabel(detail.Name, rs.Name), fullName)
			out.byID[detail.ID] = rulesetMeta{
				verified:         false,
				unverifiedReason: reason,
			}
			excludes := normalizeExcludePatterns(detail.Conditions.RefName.Exclude, detail.Target, defaultBranch)
			for _, inc := range detail.Conditions.RefName.Include {
				appendUnverifiedPattern(&out, detail.Target, inc, excludes, defaultBranch, reason)
			}
			continue
		}

		allowsWriteBypass, bypassReason := classifyRulesetBypassActors(*detail.BypassActors)
		meta := rulesetMeta{
			verified:          true,
			allowsWriteBypass: allowsWriteBypass,
			bypassReason:      bypassReason,
			bypassCount:       len(*detail.BypassActors),
		}
		out.byID[detail.ID] = meta

		prot := rulesSliceToProtection(detail.Rules, allowsWriteBypass, bypassReason, len(*detail.BypassActors))
		excludes := normalizeExcludePatterns(detail.Conditions.RefName.Exclude, detail.Target, defaultBranch)

		for _, inc := range detail.Conditions.RefName.Include {
			switch detail.Target {
			case "tag":
				pat := normalizeRulesetRefPattern(inc, "refs/tags/", defaultBranch)
				if pat != "" {
					out.tagPatterns = append(out.tagPatterns, domain.PatternRefProtection{
						Pattern:    pat,
						Excludes:   excludes,
						Protection: prot,
					})
				}
			case "branch":
				pat := normalizeRulesetRefPattern(inc, "refs/heads/", defaultBranch)
				if pat != "" && strings.ContainsAny(pat, "*?") {
					out.branchPatterns = append(out.branchPatterns, domain.PatternRefProtection{
						Pattern:    pat,
						Excludes:   excludes,
						Protection: prot,
					})
				}
			}
		}
	}
	return out
}

func appendUnverifiedPattern(out *repoRulesetInspection, target, inc string, excludes []string, defaultBranch, reason string) {
	switch target {
	case "tag":
		pat := normalizeRulesetRefPattern(inc, "refs/tags/", defaultBranch)
		if pat != "" {
			out.tagPatterns = append(out.tagPatterns, domain.PatternRefProtection{
				Pattern:          pat,
				Excludes:         excludes,
				Unverified:       true,
				UnverifiedReason: reason,
			})
		}
	case "branch":
		pat := normalizeRulesetRefPattern(inc, "refs/heads/", defaultBranch)
		if pat != "" && strings.ContainsAny(pat, "*?") {
			out.branchPatterns = append(out.branchPatterns, domain.PatternRefProtection{
				Pattern:          pat,
				Excludes:         excludes,
				Unverified:       true,
				UnverifiedReason: reason,
			})
		}
	}
}

// classifyRulesetBypassActors flags any non-admin actor (Write/Maintain/Triage/custom
// RepositoryRole, Team, GitHub App Integration, or DeployKey) granted bypass via
// "always", "pull_request" (0-approval PR merge), or "exempt".
func classifyRulesetBypassActors(actors []ghBypassActor) (bool, string) {
	for _, ba := range actors {
		mode := strings.ToLower(strings.TrimSpace(ba.BypassMode))
		if mode == "none" {
			continue
		}
		if mode == "" {
			mode = "always"
		}
		switch ba.ActorType {
		case "OrganizationAdmin":
			// Break-glass org admins already control org/repo ruleset configuration.
			continue
		case "RepositoryRole":
			if ba.ActorID == 5 {
				// Built-in Repository Admin role (5).
				continue
			}
			roleLabel := fmt.Sprintf("RepositoryRole:%d", ba.ActorID)
			switch ba.ActorID {
			case 2:
				roleLabel = "Maintain role"
			case 4:
				roleLabel = "Write role"
			}
			return true, fmt.Sprintf("%s (%s bypass)", roleLabel, mode)
		case "Team":
			return true, fmt.Sprintf("Team:%d (%s bypass)", ba.ActorID, mode)
		case "Integration":
			return true, fmt.Sprintf("GitHub App:%d (%s bypass)", ba.ActorID, mode)
		case "DeployKey":
			return true, fmt.Sprintf("DeployKey (%s bypass)", mode)
		default:
			return true, fmt.Sprintf("%s:%d (%s bypass)", ba.ActorType, ba.ActorID, mode)
		}
	}
	return false, ""
}

func normalizeExcludePatterns(raw []string, target, defaultBranch string) []string {
	if len(raw) == 0 {
		return nil
	}
	prefix := "refs/heads/"
	if target == "tag" {
		prefix = "refs/tags/"
	}
	out := make([]string, 0, len(raw))
	for _, ex := range raw {
		norm := normalizeRulesetRefPattern(ex, prefix, defaultBranch)
		if norm != "" {
			out = append(out, norm)
		}
	}
	return out
}

func normalizeRulesetRefPattern(inc, prefix, defaultBranch string) string {
	switch inc {
	case "~DEFAULT_BRANCH":
		return defaultBranch
	case "~ALL":
		return "**"
	default:
		return strings.TrimPrefix(inc, prefix)
	}
}

func firstLabel(a, b string) string {
	if strings.TrimSpace(a) != "" {
		return a
	}
	return b
}

func rulesSliceToProtection(rules []ghRuleEntry, allowsWriteBypass bool, bypassReason string, bypassCount int) domain.RefProtection {
	var p domain.RefProtection
	if len(rules) == 0 {
		return p
	}
	p.Protected = true
	p.StaleReviewsChecked = true
	p.AllowsUnreviewedWriteBypass = allowsWriteBypass
	p.BypassReason = bypassReason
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
			p.RestrictsCreations = true
			p.BlocksForcePushes = true
		}
	}
	return p
}

// probeBranchProtection evaluates Repository/Organization Rulesets per ruleset_id
// (requiring verified bypass_actors metadata before trusting a ruleset!) and
// intersects with classic branch protection (`/branches/{branch}/protection`).
func (c *Collector) probeBranchProtection(
	ctx context.Context,
	fullName string,
	branch string,
	rsInfo repoRulesetInspection,
) domain.Evidence[domain.RefProtection] {
	escapedBranch := url.PathEscape(branch)
	rulesURL := fmt.Sprintf("%s/repos/%s/rules/branches/%s", c.baseURL, fullName, escapedBranch)

	var activeRules []ghRuleEntry
	_, rulesErr := c.getJSON(ctx, rulesURL, &activeRules)

	var rulesProt domain.RefProtection
	var unverifiedRulesetReason string

	if rulesErr == nil && len(activeRules) > 0 {
		byID := make(map[int64][]ghRuleEntry)
		var order []int64
		for _, r := range activeRules {
			if _, seen := byID[r.RulesetID]; !seen {
				order = append(order, r.RulesetID)
			}
			byID[r.RulesetID] = append(byID[r.RulesetID], r)
		}

		// Check if ANY single verified ruleset enforces >= 1 independent PR review with 0 write bypasses.
		for _, rsID := range order {
			entries := byID[rsID]
			meta, found := rsInfo.byID[rsID]
			if !found || !meta.verified {
				if unverifiedRulesetReason == "" {
					if found && meta.unverifiedReason != "" {
						unverifiedRulesetReason = meta.unverifiedReason
					} else if rsInfo.listErrReason != "" {
						unverifiedRulesetReason = rsInfo.listErrReason
					} else {
						unverifiedRulesetReason = fmt.Sprintf("ruleset %d bypass_actors could not be verified on %s; grant Administration: read", rsID, fullName)
					}
				}
				continue
			}
			perRS := rulesSliceToProtection(entries, meta.allowsWriteBypass, meta.bypassReason, meta.bypassCount)
			if perRS.EnforcesIndependentReview() {
				// Also merge non_fast_forward / stale-review flags from sibling verified non-bypassed rulesets on this branch.
				for _, otherID := range order {
					if otherMeta, ok := rsInfo.byID[otherID]; ok && otherMeta.verified && !otherMeta.allowsWriteBypass {
						otherProt := rulesSliceToProtection(byID[otherID], false, "", otherMeta.bypassCount)
						perRS.BlocksForcePushes = perRS.BlocksForcePushes || otherProt.BlocksForcePushes
						perRS.BlocksDeletions = perRS.BlocksDeletions || otherProt.BlocksDeletions
						perRS.DismissesStaleReviews = perRS.DismissesStaleReviews || otherProt.DismissesStaleReviews
						perRS.RequiresLastPushApproval = perRS.RequiresLastPushApproval || otherProt.RequiresLastPushApproval
					}
				}
				return domain.VerifiedFrom(perRS, "rulesets")
			}

			// Accumulate verified non-enforcing ruleset metadata for reporting if classic protection is disabled.
			if perRS.Protected {
				rulesProt.Protected = true
				rulesProt.StaleReviewsChecked = true
			}
			if perRS.RequiresPullRequest {
				rulesProt.RequiresPullRequest = true
				if perRS.RequiredApprovingReviews > rulesProt.RequiredApprovingReviews {
					rulesProt.RequiredApprovingReviews = perRS.RequiredApprovingReviews
				}
				if perRS.AllowsUnreviewedWriteBypass {
					rulesProt.AllowsUnreviewedWriteBypass = true
					if rulesProt.BypassReason == "" {
						rulesProt.BypassReason = perRS.BypassReason
					}
				}
			}
			rulesProt.BlocksForcePushes = rulesProt.BlocksForcePushes || perRS.BlocksForcePushes
			rulesProt.BlocksDeletions = rulesProt.BlocksDeletions || perRS.BlocksDeletions
		}
	}

	// Probe classic branch protection (`/branches/{branch}/protection`)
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
		if unverifiedRulesetReason != "" {
			return domain.Unverified[domain.RefProtection](unverifiedRulesetReason)
		}
		var apiErr *httpx.APIError
		if errors.As(classicErr, &apiErr) {
			if apiErr.StatusCode == http.StatusNotFound && strings.Contains(strings.ToLower(apiErr.Message), "branch not protected") {
				return domain.VerifiedFrom(rulesProt, "branch_protection")
			}
			if apiErr.IsPermissionDenied() || apiErr.StatusCode == http.StatusNotFound {
				return domain.Unverified[domain.RefProtection](
					fmt.Sprintf("classic branch protection unreadable on %s (%s); grant Administration: read", fullName, apiErr.Message))
			}
		}
		return domain.Unverified[domain.RefProtection](classicErr.Error())
	}

	var classicProt domain.RefProtection
	classicProt.Protected = true
	classicProt.StaleReviewsChecked = true
	if classic.AllowForcePushes != nil && classic.AllowForcePushes.Enabled {
		classicProt.AllowsForcePushes = true
	} else {
		classicProt.BlocksForcePushes = true
	}
	if classic.AllowDeletions == nil || !classic.AllowDeletions.Enabled {
		classicProt.BlocksDeletions = true
	}
	if classic.RequiredPullRequestReviews != nil {
		classicProt.RequiresPullRequest = true
		classicProt.RequiredApprovingReviews = classic.RequiredPullRequestReviews.RequiredApprovingReviewCount
		classicProt.DismissesStaleReviews = classic.RequiredPullRequestReviews.DismissStaleReviews
		classicProt.RequiresCodeOwnerReviews = classic.RequiredPullRequestReviews.RequireCodeOwnerReviews
		classicProt.RequiresLastPushApproval = classic.RequiredPullRequestReviews.RequireLastPushApproval
		if bpa := classic.RequiredPullRequestReviews.BypassPullRequestAllowances; bpa != nil {
			totalBypass := len(bpa.Users) + len(bpa.Teams) + len(bpa.Apps)
			classicProt.BypassActorCount = totalBypass
			if totalBypass > 0 {
				classicProt.AllowsUnreviewedWriteBypass = true
				classicProt.BypassReason = fmt.Sprintf("classic bypass_pull_request_allowances (%d user/team/app actor(s))", totalBypass)
			}
		}
	}

	// If classic protection fails to enforce independent review while an unverified
	// ruleset was also present on the branch, fail closed to Unverified rather than
	// guessing whether the unverified ruleset locked the branch.
	if !classicProt.EnforcesIndependentReview() && unverifiedRulesetReason != "" {
		return domain.Unverified[domain.RefProtection](unverifiedRulesetReason)
	}

	return domain.VerifiedFrom(classicProt, "branch_protection")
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
			return domain.Unverified[[]domain.WorkflowSignal](
				fmt.Sprintf("unable to read workflow file %s on %s: %v", entry.Path, fullName, err))
		}
		if fileObj.Encoding != "base64" {
			return domain.Unverified[[]domain.WorkflowSignal](
				fmt.Sprintf("unsupported content encoding %q for workflow %s on %s", fileObj.Encoding, entry.Path, fullName))
		}
		decoded, err := base64.StdEncoding.DecodeString(strings.ReplaceAll(fileObj.Content, "\n", ""))
		if err != nil {
			return domain.Unverified[[]domain.WorkflowSignal](
				fmt.Sprintf("decode base64 workflow %s on %s: %v", entry.Path, fullName, err))
		}
		sig, err := githuboidc.ParseWorkflowYAML(entry.Path, decoded)
		if err != nil {
			return domain.Unverified[[]domain.WorkflowSignal](err.Error())
		}
		signals = append(signals, sig)
	}
	return domain.Verified(signals)
}
