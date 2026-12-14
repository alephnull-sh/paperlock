package domain

import "time"

const ReportSchemaV1 = "paperlock.report.v1"

// FindingClass separates hollow/broken locks (`paper-lock`) from intentionally
// wide dev/PR trusts (`broad-trust`), rogue external trusts (`foreign-trust`),
// incomplete API visibility (`unverified`), and intact gates (`verified`).
type FindingClass string

const (
	ClassPaperLock    FindingClass = "paper-lock"
	ClassForeignTrust FindingClass = "foreign-trust"
	ClassBroadTrust   FindingClass = "broad-trust"
	ClassUnverified   FindingClass = "unverified"
	ClassVerified     FindingClass = "verified"
)

// ReachabilityTier classifies the weakest VCS actor who can mint a valid OIDC
// token accepted by a federated cloud identity.
type ReachabilityTier string

const (
	TierInternetReachable ReachabilityTier = "internet-reachable"
	TierAnyOrgRepo        ReachabilityTier = "any-org-repo"
	TierSingleWriter      ReachabilityTier = "single-writer-unreviewed"
	TierReviewedGate      ReachabilityTier = "reviewed-gate"
	TierOrphanedTrust     ReachabilityTier = "orphaned-trust"
	TierClaimDrift        ReachabilityTier = "claim-drift"
	TierUnverified        ReachabilityTier = "unverified"
)

type Severity string

const (
	SeverityCritical Severity = "critical"
	SeverityHigh     Severity = "high"
	SeverityMedium   Severity = "medium"
	SeverityLow      Severity = "low"
	SeverityInfo     Severity = "info"
)

type DefectCode string

const (
	DefectOpenSubject                 DefectCode = "open-subject"
	DefectMissingAudience             DefectCode = "missing-audience"
	DefectVacuousForAllValues         DefectCode = "vacuous-forallvalues"
	DefectUnanchoredOrgPrefix         DefectCode = "unanchored-org-prefix"
	DefectPublicPRTargetOIDC          DefectCode = "public-pr-target-oidc"
	DefectDeletedMutableTarget        DefectCode = "deleted-mutable-target"
	DefectForeignOrgTrust             DefectCode = "foreign-org-trust"
	DefectOrgWildcard                 DefectCode = "org-wildcard"
	DefectUnanchoredRepoPrefix        DefectCode = "unanchored-repo-prefix"
	DefectUnconstrainedWorkflowCaller DefectCode = "unconstrained-workflow-caller"
	DefectSelfEditableCustomProp      DefectCode = "self-editable-custom-property"
	DefectUnprotectedBranch           DefectCode = "unprotected-branch"
	DefectStaleReviewRetention        DefectCode = "stale-review-retention"
	DefectUnprotectedTag              DefectCode = "unprotected-tag"
	DefectMissingEnvironment          DefectCode = "missing-environment-auto-creatable"
	DefectWildcardEnvironment         DefectCode = "wildcard-environment"
	DefectEmptyEnvironmentGate        DefectCode = "empty-environment-gate"
	DefectSelfReviewEnvironment       DefectCode = "self-review-environment"
	DefectUnrestrictedEnvBranches     DefectCode = "unrestricted-env-branch-policy"
	DefectRepoBranchWildcard          DefectCode = "repo-branch-wildcard"
	DefectPullRequestTrust            DefectCode = "pull-request-trust"
	DefectCustomSubTemplateDrift      DefectCode = "custom-sub-template-drift"
	DefectOrphanedDeletedTarget       DefectCode = "orphaned-deleted-target"
	DefectOrphanedArchivedRepo        DefectCode = "orphaned-archived-repo"
	DefectInsufficientGitHubPerms     DefectCode = "insufficient-github-permissions"
	DefectUnsupportedExpression       DefectCode = "unsupported-policy-expression"
	DefectUncomputedCandidate         DefectCode = "uncomputed-candidate-policy"
	DefectNone                        DefectCode = "none"
)

// TokenWitness captures the concrete synthetic OIDC JWT payload that satisfied
// the cloud trust rule during attacker-persona evaluation.
type TokenWitness struct {
	Persona  ReachabilityTier  `json:"persona"`
	Issuer   string            `json:"iss"`
	Audience string            `json:"aud"`
	Subject  string            `json:"sub"`
	Claims   map[string]string `json:"claims,omitempty"`
}

// Finding represents a single evaluated trust-rule finding on a cloud identity.
type Finding struct {
	IdentityID     string           `json:"identity_id"`
	IdentityName   string           `json:"identity_name,omitempty"`
	Provider       CloudProvider    `json:"provider"`
	RuleID         string           `json:"rule_id"`
	Class          FindingClass     `json:"class"`
	Tier           ReachabilityTier `json:"tier"`
	Severity       Severity         `json:"severity"`
	Defect         DefectCode       `json:"defect"`
	Gated          bool             `json:"gated"`
	TargetRepo     string           `json:"target_repo,omitempty"`
	TargetScope    string           `json:"target_scope,omitempty"`
	Summary        string           `json:"summary"`
	Remediation    string           `json:"remediation,omitempty"`
	SourceLocation string           `json:"source_location,omitempty"`
	Witness        *TokenWitness    `json:"witness,omitempty"`
}

// IdentityResult aggregates rule-level findings for a single cloud identity.
type IdentityResult struct {
	Identity   CloudIdentity    `json:"identity"`
	WorstClass FindingClass     `json:"worst_class"`
	WorstTier  ReachabilityTier `json:"worst_tier"`
	Gated      bool             `json:"gated"`
	Findings   []Finding        `json:"findings"`
}

type ReportSummary struct {
	TotalIdentities     int `json:"total_identities"`
	VerifiedIdentities  int `json:"verified_identities"`
	PaperLockCount      int `json:"paper_lock_count"`
	ForeignTrustCount   int `json:"foreign_trust_count"`
	ExposedBroadCount   int `json:"exposed_broad_trust_count"`
	BenignBroadCount    int `json:"benign_broad_trust_count"`
	UnverifiedCount     int `json:"unverified_count"`
	GatedFindingsCount  int `json:"gated_findings_count"`
	ReferencedRepoCount int `json:"referenced_repo_count"`
}

// Report is the top-level `paperlock.report.v1` verification output.
type Report struct {
	SchemaVersion string           `json:"schema_version"`
	GeneratedAt   time.Time        `json:"generated_at"`
	Summary       ReportSummary    `json:"summary"`
	Results       []IdentityResult `json:"results"`
	ExitCode      int              `json:"exit_code"`
}
