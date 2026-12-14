package policy

import (
	"fmt"

	"github.com/alephnull-sh/paperlock/internal/domain"
)

// UnsupportedExpressionError indicates a trust policy uses an operator, syntax
// version, or function outside the deterministic evaluator's supported set.
// Callers must surface this as `unverified`, never `verified`.
type UnsupportedExpressionError struct {
	Dialect string
	Reason  string
}

func (e *UnsupportedExpressionError) Error() string {
	return fmt.Sprintf("unsupported %s trust expression: %s", e.Dialect, e.Reason)
}

// CompiledRule is a normalized, executable cloud OIDC trust rule (one IAM Allow
// statement combined with policy Denies, one Entra FIC/FFIC, or one GCP WIF
// Provider × IAM Binding intersection).
type CompiledRule interface {
	ID() string
	Description() string
	Disabled() bool
	Evaluate(bag domain.ClaimBag) (bool, error)
	Hints() ScopeHints
}

// ScopeHints summarizes the structural constraints and intended boundaries
// extracted from a CompiledRule's AST so the cross-plane resolver knows which
// GitHub entities to probe and whether any opaque constraint could not be extracted.
type ScopeHints struct {
	Issuers                []string
	Audiences              []string
	MissingAudienceCheck   bool
	LooseAudiencePattern   string
	AudienceMismatchReason string
	VacuousKeys            []string
	OpaqueConstraintReason string
	Selectors              []TargetSelector
}

// TargetSelector describes one disjunctive branch of a cloud trust rule's
// intended GitHub target boundary.
type TargetSelector struct {
	Org                    string
	OwnerID                int64
	Repo                   string // exact "owner/repo" when non-wildcarded
	RepoPattern            string // wildcarded pattern such as "acme/*" or "acme/app*"
	RepoID                 int64
	Environment            string
	Ref                    string // e.g. "refs/heads/main", "refs/tags/v*", "refs/heads/*"
	WorkflowRef            string // e.g. "acme/infra/.github/workflows/deploy.yml@refs/heads/main"
	AllowsPullRequest      bool
	CustomProperties       map[string]string
	ExpectsImmutableSub    *bool
	HasImmutableIDPin      bool
	IsOpenSubject          bool
	IsUnanchoredOrgPrefix  bool
	IsOrgWildcard          bool
	IsUnanchoredRepoPrefix bool
	IsBranchWildcard       bool
	IsEnvWildcard          bool
}

// HasSpecificGateIntent returns true when the cloud rule attempts to restrict
// execution to a named or prefix-matched environment, specific branch, tag ref,
// reusable workflow ref, or custom property (as opposed to an intentionally
// wide repo/branch/PR wildcard).
func (s TargetSelector) HasSpecificGateIntent() bool {
	if s.IsEnvWildcard {
		return true
	}
	if s.WorkflowRef != "" {
		return true
	}
	if s.IsOpenSubject || s.IsOrgWildcard || s.IsUnanchoredOrgPrefix || s.IsUnanchoredRepoPrefix || s.IsBranchWildcard || s.AllowsPullRequest {
		if len(s.CustomProperties) > 0 && !s.IsBranchWildcard && !s.AllowsPullRequest {
			return true
		}
		if s.Environment != "" {
			return true
		}
		return false
	}
	if s.Environment != "" {
		return true
	}
	if len(s.CustomProperties) > 0 {
		return true
	}
	if s.Ref != "" {
		return true
	}
	return false
}
