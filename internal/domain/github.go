package domain

import (
	"strings"
	"time"
)

const VCSBundleSchemaV1 = "paperlock.vcs-bundle.v1"

// GitHubSnapshot is the decoupled VCS control-plane snapshot format (`paperlock.vcs-bundle.v1`).
type GitHubSnapshot struct {
	SchemaVersion string                              `json:"schema_version"`
	CapturedAt    time.Time                           `json:"captured_at"`
	Orgs          map[string]Evidence[OrgGovernance]  `json:"orgs,omitempty"`
	Repos         map[string]Evidence[RepoGovernance] `json:"repos,omitempty"`
}

// LookupOrg performs a case-insensitive lookup of organization governance.
func (s GitHubSnapshot) LookupOrg(org string) (Evidence[OrgGovernance], bool) {
	if s.Orgs == nil {
		return Evidence[OrgGovernance]{}, false
	}
	if ev, ok := s.Orgs[org]; ok {
		return ev, true
	}
	lower := strings.ToLower(org)
	for k, ev := range s.Orgs {
		if strings.ToLower(k) == lower {
			return ev, true
		}
	}
	return Evidence[OrgGovernance]{}, false
}

// LookupRepo performs a case-insensitive lookup of `owner/repo` governance.
func (s GitHubSnapshot) LookupRepo(fullName string) (Evidence[RepoGovernance], bool) {
	if s.Repos == nil {
		return Evidence[RepoGovernance]{}, false
	}
	if ev, ok := s.Repos[fullName]; ok {
		return ev, true
	}
	lower := strings.ToLower(fullName)
	for k, ev := range s.Repos {
		if strings.ToLower(k) == lower {
			return ev, true
		}
	}
	return Evidence[RepoGovernance]{}, false
}

type CustomPropertyEditPolicy string

const (
	EditableByOrgActors        CustomPropertyEditPolicy = "org_actors"
	EditableByOrgAndRepoActors CustomPropertyEditPolicy = "org_and_repo_actors"
)

type CustomPropertySchema struct {
	PropertyName     string                   `json:"property_name"`
	ValueType        string                   `json:"value_type,omitempty"`
	DefaultValue     string                   `json:"default_value,omitempty"`
	ValuesEditableBy CustomPropertyEditPolicy `json:"values_editable_by"`
}

type OIDCSubjectCustomization struct {
	UseDefault       bool     `json:"use_default"`
	IncludeClaimKeys []string `json:"include_claim_keys,omitempty"`
}

type OrgGovernance struct {
	Login                  string                                    `json:"login"`
	ID                     int64                                     `json:"id"`
	OIDCSubjectTemplate    Evidence[OIDCSubjectCustomization]        `json:"oidc_subject_template"`
	CustomPropertiesSchema map[string]Evidence[CustomPropertySchema] `json:"custom_properties_schema,omitempty"`
}

type RepoGovernance struct {
	Owner                             string                                 `json:"owner"`
	Name                              string                                 `json:"name"`
	FullName                          string                                 `json:"full_name"`
	ID                                int64                                  `json:"id"`
	OwnerID                           int64                                  `json:"owner_id"`
	Private                           bool                                   `json:"private"`
	Archived                          bool                                   `json:"archived"`
	AllowForking                      bool                                   `json:"allow_forking"`
	DefaultBranch                     string                                 `json:"default_branch"`
	CreatedAt                         time.Time                              `json:"created_at"`
	OIDCSubjectTemplate               Evidence[OIDCSubjectCustomization]     `json:"oidc_subject_template"`
	CustomProperties                  Evidence[map[string]string]            `json:"custom_properties"`
	Branches                          map[string]Evidence[RefProtection]     `json:"branches,omitempty"`
	ProtectedBranchesUnverifiedReason string                                 `json:"protected_branches_unverified_reason,omitempty"`
	BranchPatterns                    []PatternRefProtection                 `json:"branch_patterns,omitempty"`
	Tags                              map[string]Evidence[RefProtection]     `json:"tags,omitempty"`
	TagPatterns                       []PatternRefProtection                 `json:"tag_patterns,omitempty"`
	Environments                      map[string]Evidence[EnvironmentConfig] `json:"environments,omitempty"`
	Workflows                         Evidence[[]WorkflowSignal]             `json:"workflows"`
}

type PatternRefProtection struct {
	Pattern          string        `json:"pattern"`
	Excludes         []string      `json:"excludes,omitempty"`
	Protection       RefProtection `json:"protection"`
	Unverified       bool          `json:"unverified,omitempty"`
	UnverifiedReason string        `json:"unverified_reason,omitempty"`
}

// RefProtection normalizes GitHub Repository Rulesets and classic branch/tag protection.
type RefProtection struct {
	Protected                   bool   `json:"protected"`
	RequiresPullRequest         bool   `json:"requires_pull_request"`
	RequiredApprovingReviews    int    `json:"required_approving_reviews"`
	DismissesStaleReviews       bool   `json:"dismisses_stale_reviews"`
	RequiresCodeOwnerReviews    bool   `json:"requires_code_owner_reviews"`
	RequiresLastPushApproval    bool   `json:"requires_last_push_approval"`
	StaleReviewsChecked         bool   `json:"stale_reviews_checked,omitempty"`
	BlocksForcePushes           bool   `json:"blocks_force_pushes"`
	AllowsForcePushes           bool   `json:"allows_force_pushes,omitempty"`
	BlocksDeletions             bool   `json:"blocks_deletions"`
	RestrictsCreations          bool   `json:"restricts_creations"`
	AllowsUnreviewedWriteBypass bool   `json:"allows_unreviewed_write_bypass"`
	BypassActorCount            int    `json:"bypass_actor_count,omitempty"`
	BypassReason                string `json:"bypass_reason,omitempty"`
}

// EnforcesIndependentReview returns true when a single repository writer cannot
// land unreviewed changes on this ref without at least one independent review.
func (p RefProtection) EnforcesIndependentReview() bool {
	if !p.Protected || p.AllowsUnreviewedWriteBypass || p.AllowsForcePushes {
		return false
	}
	return p.RequiresPullRequest && p.RequiredApprovingReviews >= 1
}

// EnforcesRestrictedTagCreation returns true when ordinary repository writers
// cannot create or move matching tags without review/admin restriction.
func (p RefProtection) EnforcesRestrictedTagCreation() bool {
	if !p.Protected || p.AllowsUnreviewedWriteBypass || p.AllowsForcePushes {
		return false
	}
	return p.RestrictsCreations && p.BlocksForcePushes
}

type DeploymentBranchPolicyMode string

const (
	EnvBranchPolicyAllBranches       DeploymentBranchPolicyMode = "all_branches"
	EnvBranchPolicyProtectedBranches DeploymentBranchPolicyMode = "protected_branches"
	EnvBranchPolicyCustomPatterns    DeploymentBranchPolicyMode = "custom_patterns"
)

type DeploymentRefPattern struct {
	Pattern string `json:"pattern"`
	RefType string `json:"ref_type,omitempty"` // "branch" or "tag"
}

// EnvironmentConfig models GitHub Actions Environment protection rules and branch policies.
type EnvironmentConfig struct {
	Name                   string                     `json:"name"`
	RequiredReviewersCount int                        `json:"required_reviewers_count"`
	PreventSelfReview      bool                       `json:"prevent_self_review"`
	BranchPolicyMode       DeploymentBranchPolicyMode `json:"branch_policy_mode"`
	CustomBranchPolicies   []DeploymentRefPattern     `json:"custom_branch_policies,omitempty"`
}

// WorkflowSignal captures only the OIDC-relevant mechanics of a committed workflow file.
type WorkflowSignal struct {
	Path                   string   `json:"path"`
	GrantsIDTokenWrite     bool     `json:"grants_id_token_write"`
	IDTokenEnvironments    []string `json:"id_token_environments,omitempty"`
	HasUngatedIDToken      bool     `json:"has_ungated_id_token,omitempty"`
	HasPullRequestTarget   bool     `json:"has_pull_request_target"`
	HasPullRequest         bool     `json:"has_pull_request"`
	HasWorkflowDispatch    bool     `json:"has_workflow_dispatch"`
	HasWorkflowRun         bool     `json:"has_workflow_run"`
	ReferencedEnvironments []string `json:"referenced_environments,omitempty"`
}

// ResolveBranchProtection returns the protection evidence for a branch name
// (without `refs/heads/`), checking exact entries first and then merging all
// matching non-excluded pattern rulesets.
func (r RepoGovernance) ResolveBranchProtection(branch string) Evidence[RefProtection] {
	branch = strings.TrimPrefix(branch, "refs/heads/")
	if r.Branches != nil {
		if ev, ok := r.Branches[branch]; ok {
			return ev
		}
	}

	var matched []PatternRefProtection
	for _, pat := range r.BranchPatterns {
		if matchesPatternWithExcludes(pat.Pattern, pat.Excludes, branch) {
			matched = append(matched, pat)
		}
	}
	if len(matched) == 0 {
		return Missing[RefProtection]("no branch protection or ruleset matched " + branch)
	}
	return mergeBranchPatterns(matched)
}

// ResolveTagProtection returns the protection evidence for a tag name
// (without `refs/tags/`), checking exact entries first and then merging all
// matching non-excluded tag rulesets.
func (r RepoGovernance) ResolveTagProtection(tag string) Evidence[RefProtection] {
	tag = strings.TrimPrefix(tag, "refs/tags/")
	if r.Tags != nil {
		if ev, ok := r.Tags[tag]; ok {
			return ev
		}
	}

	var matched []PatternRefProtection
	for _, pat := range r.TagPatterns {
		if pat.Pattern == tag || matchesPatternWithExcludes(pat.Pattern, pat.Excludes, tag) {
			matched = append(matched, pat)
		}
	}
	if len(matched) == 0 {
		return Missing[RefProtection]("no tag protection or ruleset matched " + tag)
	}
	return mergeTagPatterns(matched)
}

func mergeBranchPatterns(matched []PatternRefProtection) Evidence[RefProtection] {
	// GitHub rulesets stack intersectionally: if ANY verified active ruleset
	// covering this branch enforces independent review without write bypass,
	// no non-bypass actor can push unreviewed commits even if another ruleset
	// on the same branch has bypasses.
	for _, pat := range matched {
		if !pat.Unverified && pat.Protection.EnforcesIndependentReview() {
			return VerifiedFrom(pat.Protection, "branch_pattern:"+pat.Pattern)
		}
	}
	for _, pat := range matched {
		if pat.Unverified {
			reason := pat.UnverifiedReason
			if reason == "" {
				reason = "ruleset bypass actors could not be verified"
			}
			return Unverified[RefProtection](reason)
		}
	}
	// All matching rulesets were verified, and none enforced independent review.
	var merged RefProtection
	for _, pat := range matched {
		p := pat.Protection
		if p.Protected {
			merged.Protected = true
		}
		if p.RequiresPullRequest {
			merged.RequiresPullRequest = true
			if p.RequiredApprovingReviews > merged.RequiredApprovingReviews {
				merged.RequiredApprovingReviews = p.RequiredApprovingReviews
			}
			if p.AllowsUnreviewedWriteBypass {
				merged.AllowsUnreviewedWriteBypass = true
				if merged.BypassReason == "" {
					merged.BypassReason = p.BypassReason
				}
			}
		}
		merged.BlocksForcePushes = merged.BlocksForcePushes || p.BlocksForcePushes
		merged.BlocksDeletions = merged.BlocksDeletions || p.BlocksDeletions
	}
	return VerifiedFrom(merged, "branch_pattern:"+matched[0].Pattern)
}

func mergeTagPatterns(matched []PatternRefProtection) Evidence[RefProtection] {
	var merged RefProtection
	hasUnverified := false
	unverifiedReason := ""

	for _, pat := range matched {
		if pat.Unverified {
			hasUnverified = true
			if unverifiedReason == "" {
				unverifiedReason = pat.UnverifiedReason
			}
			continue
		}
		p := pat.Protection
		if p.Protected {
			merged.Protected = true
		}
		if !p.AllowsUnreviewedWriteBypass && !p.AllowsForcePushes {
			if p.RestrictsCreations {
				merged.RestrictsCreations = true
			}
			if p.BlocksForcePushes {
				merged.BlocksForcePushes = true
			}
			if p.BlocksDeletions {
				merged.BlocksDeletions = true
			}
		} else {
			if merged.BypassReason == "" {
				merged.BypassReason = p.BypassReason
			}
		}
	}

	if merged.EnforcesRestrictedTagCreation() {
		return VerifiedFrom(merged, "tag_pattern:"+matched[0].Pattern)
	}
	if hasUnverified {
		if unverifiedReason == "" {
			unverifiedReason = "tag ruleset bypass actors could not be verified"
		}
		return Unverified[RefProtection](unverifiedReason)
	}
	if merged.Protected && !merged.EnforcesRestrictedTagCreation() && merged.BypassReason != "" {
		merged.AllowsUnreviewedWriteBypass = true
	}
	return VerifiedFrom(merged, "tag_pattern:"+matched[0].Pattern)
}

func matchesPatternWithExcludes(pattern string, excludes []string, ref string) bool {
	if !MatchGitHubRefPattern(pattern, ref) {
		return false
	}
	for _, ex := range excludes {
		if MatchGitHubRefPattern(ex, ref) {
			return false
		}
	}
	return true
}

// MatchGitHubRefPattern matches GitHub fnmatch/ruleset ref patterns where `*`
// matches within a single `/` segment, `**` matches across `/`, and `?` matches
// any single non-`/` character.
func MatchGitHubRefPattern(pattern, value string) bool {
	if pattern == "*" || pattern == "**" {
		return true
	}
	return matchFnmatch(pattern, value)
}

func matchFnmatch(pat, val string) bool {
	for len(pat) > 0 {
		if strings.HasPrefix(pat, "**") {
			for len(pat) > 0 && pat[0] == '*' {
				pat = pat[1:]
			}
			if len(pat) == 0 {
				return true
			}
			// `**/foo` can also match `foo` at zero directory depth
			if pat[0] == '/' && matchFnmatch(pat[1:], val) {
				return true
			}
			for i := 0; i <= len(val); i++ {
				if matchFnmatch(pat, val[i:]) {
					return true
				}
			}
			return false
		}
		switch pat[0] {
		case '*':
			pat = pat[1:]
			for i := 0; i <= len(val); i++ {
				if matchFnmatch(pat, val[i:]) {
					return true
				}
				if i < len(val) && val[i] == '/' {
					break
				}
			}
			return false
		case '?':
			if len(val) == 0 || val[0] == '/' {
				return false
			}
			pat = pat[1:]
			val = val[1:]
		default:
			if len(val) == 0 || pat[0] != val[0] {
				return false
			}
			pat = pat[1:]
			val = val[1:]
		}
	}
	return len(val) == 0
}
