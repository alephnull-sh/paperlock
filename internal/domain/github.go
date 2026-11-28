package domain

import (
	"path"
	"strings"
	"time"
)

const VCSBundleSchemaV1 = "paperlock.vcs-bundle.v1"

// ImmutableSubjectCutoverUTC is the date (2026-07-15T00:00:00Z) after which
// newly created or renamed GitHub repositories default to immutable
// `repo:OWNER@OWNER_ID/REPO@REPO_ID:...` OIDC `sub` claims.
var ImmutableSubjectCutoverUTC = time.Date(2026, time.July, 15, 0, 0, 0, 0, time.UTC)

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
	ImmutableSubjectOptIn  *bool                                     `json:"immutable_subject_opt_in,omitempty"`
	OIDCSubjectTemplate    Evidence[OIDCSubjectCustomization]        `json:"oidc_subject_template"`
	CustomPropertiesSchema map[string]Evidence[CustomPropertySchema] `json:"custom_properties_schema,omitempty"`
}

type RepoGovernance struct {
	Owner                        string                                 `json:"owner"`
	Name                         string                                 `json:"name"`
	FullName                     string                                 `json:"full_name"`
	ID                           int64                                  `json:"id"`
	OwnerID                      int64                                  `json:"owner_id"`
	Private                      bool                                   `json:"private"`
	Archived                     bool                                   `json:"archived"`
	AllowForking                 bool                                   `json:"allow_forking"`
	DefaultBranch                string                                 `json:"default_branch"`
	CreatedAt                    time.Time                              `json:"created_at"`
	RenamedAfterImmutableCutover bool                                   `json:"renamed_after_immutable_cutover,omitempty"`
	ImmutableSubjectOptIn        *bool                                  `json:"immutable_subject_opt_in,omitempty"`
	OIDCSubjectTemplate          Evidence[OIDCSubjectCustomization]     `json:"oidc_subject_template"`
	CustomProperties             Evidence[map[string]string]            `json:"custom_properties"`
	Branches                     map[string]Evidence[RefProtection]     `json:"branches,omitempty"`
	BranchPatterns               []PatternRefProtection                 `json:"branch_patterns,omitempty"`
	Tags                         map[string]Evidence[RefProtection]     `json:"tags,omitempty"`
	TagPatterns                  []PatternRefProtection                 `json:"tag_patterns,omitempty"`
	Environments                 map[string]Evidence[EnvironmentConfig] `json:"environments,omitempty"`
	Workflows                    Evidence[[]WorkflowSignal]             `json:"workflows"`
	CodeownersProtectsWorkflows  Evidence[bool]                         `json:"codeowners_protects_workflows"`
}

type PatternRefProtection struct {
	Pattern    string        `json:"pattern"`
	Protection RefProtection `json:"protection"`
}

// RefProtection normalizes GitHub Repository Rulesets and classic branch/tag protection.
type RefProtection struct {
	Protected                   bool `json:"protected"`
	RequiresPullRequest         bool `json:"requires_pull_request"`
	RequiredApprovingReviews    int  `json:"required_approving_reviews"`
	DismissesStaleReviews       bool `json:"dismisses_stale_reviews"`
	RequiresCodeOwnerReviews    bool `json:"requires_code_owner_reviews"`
	RequiresLastPushApproval    bool `json:"requires_last_push_approval"`
	BlocksForcePushes           bool `json:"blocks_force_pushes"`
	BlocksDeletions             bool `json:"blocks_deletions"`
	RestrictsCreations          bool `json:"restricts_creations"`
	AllowsUnreviewedWriteBypass bool `json:"allows_unreviewed_write_bypass"`
	BypassActorCount            int  `json:"bypass_actor_count,omitempty"`
}

// EnforcesIndependentReview returns true when a single repository writer cannot
// land unreviewed changes on this ref without at least one independent review.
func (p RefProtection) EnforcesIndependentReview() bool {
	if !p.Protected || p.AllowsUnreviewedWriteBypass {
		return false
	}
	return p.RequiresPullRequest && p.RequiredApprovingReviews >= 1
}

// EnforcesRestrictedTagCreation returns true when ordinary repository writers
// cannot create or move matching tags without review/admin restriction.
func (p RefProtection) EnforcesRestrictedTagCreation() bool {
	if !p.Protected || p.AllowsUnreviewedWriteBypass {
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
	CanAdminsBypass        bool                       `json:"can_admins_bypass"`
	BranchPolicyMode       DeploymentBranchPolicyMode `json:"branch_policy_mode"`
	CustomBranchPolicies   []DeploymentRefPattern     `json:"custom_branch_policies,omitempty"`
}

// WorkflowSignal captures only the OIDC-relevant mechanics of a committed workflow file.
type WorkflowSignal struct {
	Path                    string   `json:"path"`
	GrantsIDTokenWrite      bool     `json:"grants_id_token_write"`
	HasPullRequestTarget    bool     `json:"has_pull_request_target"`
	HasPullRequest          bool     `json:"has_pull_request"`
	HasWorkflowDispatch     bool     `json:"has_workflow_dispatch"`
	HasWorkflowRun          bool     `json:"has_workflow_run"`
	ReferencedEnvironments  []string `json:"referenced_environments,omitempty"`
	ReusableWorkflowTargets []string `json:"reusable_workflow_targets,omitempty"`
}

// ResolveBranchProtection returns the protection evidence for a branch name
// (without `refs/heads/`), checking exact entries first and then pattern rulesets.
func (r RepoGovernance) ResolveBranchProtection(branch string) Evidence[RefProtection] {
	branch = strings.TrimPrefix(branch, "refs/heads/")
	if r.Branches != nil {
		if ev, ok := r.Branches[branch]; ok {
			return ev
		}
	}
	for _, pat := range r.BranchPatterns {
		if matched, _ := path.Match(pat.Pattern, branch); matched || pat.Pattern == "*" || pat.Pattern == "**" {
			return VerifiedFrom(pat.Protection, "branch_pattern:"+pat.Pattern)
		}
	}
	return Missing[RefProtection]("no branch protection or ruleset matched " + branch)
}

// ResolveTagProtection returns the protection evidence for a tag name or pattern
// (without `refs/tags/`).
func (r RepoGovernance) ResolveTagProtection(tag string) Evidence[RefProtection] {
	tag = strings.TrimPrefix(tag, "refs/tags/")
	if r.Tags != nil {
		if ev, ok := r.Tags[tag]; ok {
			return ev
		}
	}
	for _, pat := range r.TagPatterns {
		if pat.Pattern == tag || pat.Pattern == "*" || pat.Pattern == "**" {
			return VerifiedFrom(pat.Protection, "tag_pattern:"+pat.Pattern)
		}
		if matched, _ := path.Match(pat.Pattern, tag); matched {
			return VerifiedFrom(pat.Protection, "tag_pattern:"+pat.Pattern)
		}
	}
	return Missing[RefProtection]("no tag protection or ruleset matched " + tag)
}
