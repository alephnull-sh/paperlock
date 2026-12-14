package resolver

import (
	"fmt"
	"strings"

	"github.com/alephnull-sh/paperlock/internal/domain"
)

type gateOutcome int

const (
	gateVerified gateOutcome = iota
	gateUnverified
	gateAdvisory
	gateBroken
)

type gateAssessment struct {
	outcome            gateOutcome
	tier               domain.ReachabilityTier
	severity           domain.Severity
	defect             domain.DefectCode
	summary            string
	remediation        string
	staleReviewWarning bool
}

func evaluateBranchGate(repo domain.RepoGovernance, branch string) gateAssessment {
	cleanBranch := strings.TrimPrefix(branch, "refs/heads/")
	ev := repo.ResolveBranchProtection(cleanBranch)
	if ev.IsUnverified() {
		reason := ev.Reason
		if reason == "" {
			reason = fmt.Sprintf("branch protection for %q could not be verified (requires Administration: read)", cleanBranch)
		}
		return gateAssessment{
			outcome: gateUnverified,
			tier:    domain.TierUnverified,
			defect:  domain.DefectInsufficientGitHubPerms,
			summary: reason,
		}
	}
	if ev.IsMissing() || !ev.Value.Protected {
		return gateAssessment{
			outcome:     gateBroken,
			tier:        domain.TierSingleWriter,
			severity:    domain.SeverityCritical,
			defect:      domain.DefectUnprotectedBranch,
			summary:     fmt.Sprintf("Cloud policy restricts to branch %q on %s, but that branch has no active protection or ruleset; any repo writer can push directly and mint credentials.", cleanBranch, repo.FullName),
			remediation: fmt.Sprintf("Enforce a GitHub Repository Ruleset on %s (%s) requiring pull requests with >= 1 approving review, dismissing stale reviews, and blocking force pushes.", repo.FullName, cleanBranch),
		}
	}
	prot := ev.Value
	if !prot.EnforcesIndependentReview() {
		why := fmt.Sprintf("requires %d approving reviews", prot.RequiredApprovingReviews)
		switch {
		case prot.AllowsForcePushes:
			why = "allows direct force pushes to the branch"
		case !prot.RequiresPullRequest:
			why = "does not require pull requests before merging"
		case prot.AllowsUnreviewedWriteBypass:
			if prot.BypassReason != "" {
				why = fmt.Sprintf("allows bypass without independent review (%s)", prot.BypassReason)
			} else {
				why = "grants bypass permissions to non-admin actors"
			}
		}
		return gateAssessment{
			outcome:     gateBroken,
			tier:        domain.TierSingleWriter,
			severity:    domain.SeverityHigh,
			defect:      domain.DefectUnprotectedBranch,
			summary:     fmt.Sprintf("Cloud policy trusts branch %q on %s, but the GitHub branch rule %s; a single writer can land unreviewed workflow changes.", cleanBranch, repo.FullName, why),
			remediation: fmt.Sprintf("Require pull requests with >= 1 independent approving review, block force pushes, and remove non-admin bypass actors on %s (%s).", repo.FullName, cleanBranch),
		}
	}

	staleWarn := prot.StaleReviewsChecked && !prot.DismissesStaleReviews && !prot.RequiresLastPushApproval
	return gateAssessment{
		outcome:            gateVerified,
		tier:               domain.TierReviewedGate,
		defect:             domain.DefectNone,
		summary:            fmt.Sprintf("Branch %q on %s enforces >= %d independent PR review(s).", cleanBranch, repo.FullName, prot.RequiredApprovingReviews),
		staleReviewWarning: staleWarn,
	}
}

func evaluateTagGate(repo domain.RepoGovernance, tagExpr string) gateAssessment {
	cleanTag := strings.TrimPrefix(tagExpr, "refs/tags/")
	probeTag := cleanTag
	if strings.ContainsAny(probeTag, "*?") {
		probeTag = strings.NewReplacer("*", "0.0.1-probe", "?", "1").Replace(probeTag)
	}
	ev := repo.ResolveTagProtection(probeTag)
	if ev.IsUnverified() {
		reason := ev.Reason
		if reason == "" {
			reason = fmt.Sprintf("tag ruleset for %q could not be verified", cleanTag)
		}
		return gateAssessment{
			outcome: gateUnverified,
			tier:    domain.TierUnverified,
			defect:  domain.DefectInsufficientGitHubPerms,
			summary: reason,
		}
	}
	if ev.IsMissing() || !ev.Value.EnforcesRestrictedTagCreation() {
		detail := "matching tags are not restricted by a GitHub tag ruleset"
		if !ev.IsMissing() && ev.Value.Protected && ev.Value.AllowsUnreviewedWriteBypass {
			if ev.Value.BypassReason != "" {
				detail = fmt.Sprintf("the matching tag ruleset grants bypass (%s)", ev.Value.BypassReason)
			} else {
				detail = "the matching tag ruleset grants write-actor bypass"
			}
		}
		return gateAssessment{
			outcome:     gateBroken,
			tier:        domain.TierSingleWriter,
			severity:    domain.SeverityHigh,
			defect:      domain.DefectUnprotectedTag,
			summary:     fmt.Sprintf("Cloud policy trusts tag ref %q on %s, but %s; a repo writer can push a new tag to mint credentials.", cleanTag, repo.FullName, detail),
			remediation: fmt.Sprintf("Create a GitHub Repository Ruleset targeting refs/tags/%s that restricts tag creation and updates without write-actor bypasses.", cleanTag),
		}
	}
	return gateAssessment{
		outcome: gateVerified,
		tier:    domain.TierReviewedGate,
		defect:  domain.DefectNone,
		summary: fmt.Sprintf("Tag pattern %q on %s restricts unreviewed creation and force-updates.", cleanTag, repo.FullName),
	}
}

// evaluateEnvironmentGate models the joint security boundary of:
//  1. Environment existence (GitHub auto-creates missing workflow environments with 0 rules)
//  2. Required reviewers and `prevent_self_review`
//  3. `deployment_branch_policy` intersected with all underlying protected branches and rulesets
func evaluateEnvironmentGate(repo domain.RepoGovernance, envName string) gateAssessment {
	if repo.Environments == nil {
		return missingEnvironmentAssessment(repo, envName)
	}
	ev, found := repo.Environments[envName]
	if !found {
		return missingEnvironmentAssessment(repo, envName)
	}
	if ev.IsUnverified() {
		reason := ev.Reason
		if reason == "" {
			reason = fmt.Sprintf("GitHub environment %q on %s could not be read", envName, repo.FullName)
		}
		return gateAssessment{
			outcome: gateUnverified,
			tier:    domain.TierUnverified,
			defect:  domain.DefectInsufficientGitHubPerms,
			summary: reason,
		}
	}
	if ev.IsMissing() {
		return gateAssessment{
			outcome:     gateBroken,
			tier:        domain.TierSingleWriter,
			severity:    domain.SeverityCritical,
			defect:      domain.DefectMissingEnvironment,
			summary:     fmt.Sprintf("Cloud policy trusts environment %q on %s, which is missing (404); any repo writer can trigger auto-creation with 0 protection rules.", envName, repo.FullName),
			remediation: fmt.Sprintf("Create environment %q in %s and lock reviewers and deployment_branch_policy.", envName, repo.FullName),
		}
	}

	env := ev.Value
	branchesLocked, branchUnverifiedReason := envRestrictsToReviewedRefs(repo, env)
	hasIndependentEnvReviewer := env.RequiredReviewersCount >= 1 && env.PreventSelfReview

	if branchesLocked {
		return gateAssessment{
			outcome: gateVerified,
			tier:    domain.TierReviewedGate,
			defect:  domain.DefectNone,
			summary: fmt.Sprintf("Environment %q on %s restricts deployments to review-protected refs.", envName, repo.FullName),
		}
	}

	if branchUnverifiedReason != "" && !hasIndependentEnvReviewer {
		return gateAssessment{
			outcome: gateUnverified,
			tier:    domain.TierUnverified,
			defect:  domain.DefectInsufficientGitHubPerms,
			summary: branchUnverifiedReason,
		}
	}

	if env.RequiredReviewersCount == 0 {
		return gateAssessment{
			outcome:     gateBroken,
			tier:        domain.TierSingleWriter,
			severity:    domain.SeverityCritical,
			defect:      domain.DefectEmptyEnvironmentGate,
			summary:     fmt.Sprintf("Cloud policy trusts environment:%s on %s, but GitHub environment %q has 0 required reviewers and allows unreviewed branches; any repo writer can push a branch and mint credentials.", envName, repo.FullName, envName),
			remediation: fmt.Sprintf("Configure >= 1 required reviewer with prevent_self_review=true on environment %q and restrict deployment_branch_policy to review-protected branches.", envName),
		}
	}

	if !env.PreventSelfReview {
		return gateAssessment{
			outcome:     gateBroken,
			tier:        domain.TierSingleWriter,
			severity:    domain.SeverityHigh,
			defect:      domain.DefectSelfReviewEnvironment,
			summary:     fmt.Sprintf("GitHub environment %q on %s has prevent_self_review=false and allows unreviewed branches; a writer in the reviewer group can push a rogue workflow branch and approve their own deployment.", envName, repo.FullName),
			remediation: fmt.Sprintf("Enable prevent_self_review on environment %q and restrict deployment_branch_policy to review-protected branches.", envName),
		}
	}

	// Independent environment reviewer + prevent_self_review=true ARE active,
	// so no single writer can mint tokens without human approval (`TierReviewedGate`).
	// Surface the wide deployment_branch_policy as a non-gated hardening advisory rather than a false-positive CI break.
	return gateAssessment{
		outcome:     gateAdvisory,
		tier:        domain.TierReviewedGate,
		severity:    domain.SeverityLow,
		defect:      domain.DefectUnrestrictedEnvBranches,
		summary:     fmt.Sprintf("GitHub environment %q on %s enforces independent human approval (prevent_self_review=true), though deployment_branch_policy allows unreviewed feature branches to request deployment.", envName, repo.FullName),
		remediation: fmt.Sprintf("Restrict deployment_branch_policy on environment %q to protected branches (e.g. %s) so reviewers only approve reviewed workflow YAML.", envName, defaultBranchOrMain(repo)),
	}
}

func missingEnvironmentAssessment(repo domain.RepoGovernance, envName string) gateAssessment {
	return gateAssessment{
		outcome:     gateBroken,
		tier:        domain.TierSingleWriter,
		severity:    domain.SeverityCritical,
		defect:      domain.DefectMissingEnvironment,
		summary:     fmt.Sprintf("Cloud policy trusts environment %q on %s, which does not exist; GitHub Actions auto-creates referenced environments with 0 reviewers on first workflow run.", envName, repo.FullName),
		remediation: fmt.Sprintf("Pre-create environment %q in %s with required reviewers, prevent_self_review=true, and a deployment_branch_policy locked to protected branches.", envName, repo.FullName),
	}
}

func envRestrictsToReviewedRefs(repo domain.RepoGovernance, env domain.EnvironmentConfig) (bool, string) {
	switch env.BranchPolicyMode {
	case "", domain.EnvBranchPolicyAllBranches:
		return false, ""
	case domain.EnvBranchPolicyProtectedBranches:
		if repo.ProtectedBranchesUnverifiedReason != "" {
			return false, repo.ProtectedBranchesUnverifiedReason
		}
		defBr := defaultBranchOrMain(repo)
		res := evaluateBranchGate(repo, defBr)
		if res.outcome == gateUnverified {
			return false, res.summary
		}
		if res.outcome != gateVerified {
			return false, ""
		}
		for _, ev := range repo.Branches {
			if ev.IsUnverified() {
				return false, ev.Reason
			}
			if ev.IsVerified() && ev.Value.Protected && !ev.Value.EnforcesIndependentReview() {
				return false, ""
			}
		}
		// Check wildcard branch rulesets too: in GitHub, ANY branch matching an
		// active branch ruleset (even a deletion-only rule with 0 PR reviews) counts
		// as "protected" and is eligible to deploy under `protected_branches: true`.
		for _, pat := range repo.BranchPatterns {
			if pat.Unverified {
				reason := pat.UnverifiedReason
				if reason == "" {
					reason = fmt.Sprintf("branch ruleset %q bypass actors could not be verified", pat.Pattern)
				}
				return false, reason
			}
			if pat.Protection.Protected && !pat.Protection.EnforcesIndependentReview() {
				// Verify whether another stricter pattern ruleset covers a sample branch of this pattern.
				sampleBranch := strings.NewReplacer("**", "sub/probe", "*", "probe", "?", "1").Replace(pat.Pattern)
				sampleGate := evaluateBranchGate(repo, sampleBranch)
				if sampleGate.outcome == gateUnverified {
					return false, sampleGate.summary
				}
				if sampleGate.outcome != gateVerified {
					return false, ""
				}
			}
		}
		return true, ""
	case domain.EnvBranchPolicyCustomPatterns:
		if len(env.CustomBranchPolicies) == 0 {
			return false, ""
		}
		for _, p := range env.CustomBranchPolicies {
			if p.RefType == "tag" {
				res := evaluateTagGate(repo, p.Pattern)
				if res.outcome == gateUnverified {
					return false, res.summary
				}
				if res.outcome != gateVerified {
					return false, ""
				}
			} else {
				probe := p.Pattern
				if strings.ContainsAny(probe, "*?") {
					probe = strings.NewReplacer("**", "sub/probe", "*", "probe", "?", "1").Replace(probe)
				}
				res := evaluateBranchGate(repo, probe)
				if res.outcome == gateUnverified {
					return false, res.summary
				}
				if res.outcome != gateVerified {
					return false, ""
				}
			}
		}
		return true, ""
	default:
		return false, ""
	}
}

func defaultBranchOrMain(repo domain.RepoGovernance) string {
	if repo.DefaultBranch != "" {
		return repo.DefaultBranch
	}
	return "main"
}

type forkWorkflowExposure struct {
	workflowPath string
	trigger      string
	environment  string
}

// findPublicForkOIDCExposures identifies committed `pull_request_target` or
// `workflow_run` workflows on a public repository that grant `id-token: write`
// without a human-reviewer-gated GitHub Environment.
func findPublicForkOIDCExposures(repo domain.RepoGovernance) ([]forkWorkflowExposure, string) {
	if repo.Private {
		return nil, ""
	}
	if repo.Workflows.IsUnverified() {
		return nil, repo.Workflows.Reason
	}
	if !repo.Workflows.IsVerified() {
		return nil, ""
	}

	var out []forkWorkflowExposure
	for _, wf := range repo.Workflows.Value {
		if !wf.GrantsIDTokenWrite || (!wf.HasPullRequestTarget && !wf.HasWorkflowRun) {
			continue
		}
		trigger := "pull_request_target"
		if !wf.HasPullRequestTarget && wf.HasWorkflowRun {
			trigger = "workflow_run"
		}
		// Backwards compatibility with bundles that only recorded GrantsIDTokenWrite=true:
		if wf.HasUngatedIDToken || len(wf.IDTokenEnvironments) == 0 {
			out = append(out, forkWorkflowExposure{
				workflowPath: wf.Path,
				trigger:      trigger,
			})
		}
		// Even if an `id-token: write` job targets an environment, on `pull_request_target`
		// or `workflow_run` the workflow ALREADY executes on the default branch! Therefore
		// a branch-only deployment policy does not block an external fork PR: the environment
		// MUST require >= 1 human reviewer to pause execution before minting OIDC tokens.
		for _, envName := range wf.IDTokenEnvironments {
			if !envHasRequiredHumanReviewers(repo, envName) {
				out = append(out, forkWorkflowExposure{
					workflowPath: wf.Path,
					trigger:      trigger,
					environment:  envName,
				})
			}
		}
	}
	return out, ""
}

func envHasRequiredHumanReviewers(repo domain.RepoGovernance, envName string) bool {
	if repo.Environments == nil {
		return false
	}
	ev, ok := repo.Environments[envName]
	if !ok || !ev.IsVerified() {
		return false
	}
	return ev.Value.RequiredReviewersCount >= 1
}
