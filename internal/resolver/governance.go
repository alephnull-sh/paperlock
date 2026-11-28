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
	gateBroken
)

type gateAssessment struct {
	outcome     gateOutcome
	tier        domain.ReachabilityTier
	severity    domain.Severity
	defect      domain.DefectCode
	summary     string
	remediation string
}

func evaluateBranchGate(repo domain.RepoGovernance, branch string) gateAssessment {
	cleanBranch := strings.TrimPrefix(branch, "refs/heads/")
	ev := repo.ResolveBranchProtection(cleanBranch)
	if ev.IsUnverified() {
		reason := ev.Reason
		if reason == "" {
			reason = fmt.Sprintf("branch protection for %q could not be verified (requires Administration: read for classic protection)", cleanBranch)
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
			remediation: fmt.Sprintf("Enforce a GitHub Repository Ruleset on %s (%s) requiring pull requests with >= 1 approving review and blocking force pushes.", repo.FullName, cleanBranch),
		}
	}
	prot := ev.Value
	if !prot.EnforcesIndependentReview() {
		why := fmt.Sprintf("requires %d approving reviews", prot.RequiredApprovingReviews)
		if !prot.RequiresPullRequest {
			why = "does not require pull requests before merging"
		} else if prot.AllowsUnreviewedWriteBypass {
			why = "grants direct push bypass to write-level actors"
		}
		return gateAssessment{
			outcome:     gateBroken,
			tier:        domain.TierSingleWriter,
			severity:    domain.SeverityHigh,
			defect:      domain.DefectUnprotectedBranch,
			summary:     fmt.Sprintf("Cloud policy trusts branch %q on %s, but the GitHub branch rule %s; a single writer can land unreviewed workflow changes.", cleanBranch, repo.FullName, why),
			remediation: fmt.Sprintf("Require pull requests with >= 1 independent approving review and remove write-actor bypasses on %s (%s).", repo.FullName, cleanBranch),
		}
	}
	return gateAssessment{
		outcome: gateVerified,
		tier:    domain.TierReviewedGate,
		defect:  domain.DefectNone,
		summary: fmt.Sprintf("Branch %q on %s enforces >= %d independent PR review(s).", cleanBranch, repo.FullName, prot.RequiredApprovingReviews),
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
		return gateAssessment{
			outcome:     gateBroken,
			tier:        domain.TierSingleWriter,
			severity:    domain.SeverityHigh,
			defect:      domain.DefectUnprotectedTag,
			summary:     fmt.Sprintf("Cloud policy trusts tag ref %q on %s, but matching tags are not restricted by a GitHub tag ruleset; any repo writer can push a new tag to mint credentials.", cleanTag, repo.FullName),
			remediation: fmt.Sprintf("Create a GitHub Repository Ruleset targeting refs/tags/%s that restricts tag creation/updates to release automation or reviewed workflows.", cleanTag),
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
//  1. Environment existence (GitHub auto-creates missing workflow environments with 0 rules!)
//  2. Required reviewers & `prevent_self_review`
//  3. `deployment_branch_policy` intersected with underlying branch/tag protections!
func evaluateEnvironmentGate(repo domain.RepoGovernance, envName string) gateAssessment {
	if repo.Environments == nil {
		return gateAssessment{
			outcome:     gateBroken,
			tier:        domain.TierSingleWriter,
			severity:    domain.SeverityCritical,
			defect:      domain.DefectMissingEnvironment,
			summary:     fmt.Sprintf("Cloud policy trusts environment %q on %s, which does not exist; GitHub Actions auto-creates referenced environments with 0 reviewers on first workflow run.", envName, repo.FullName),
			remediation: fmt.Sprintf("Pre-create environment %q in %s with required reviewers, prevent_self_review=true, and a deployment_branch_policy locked to protected branches.", envName, repo.FullName),
		}
	}
	ev, found := repo.Environments[envName]
	if !found {
		return gateAssessment{
			outcome:     gateBroken,
			tier:        domain.TierSingleWriter,
			severity:    domain.SeverityCritical,
			defect:      domain.DefectMissingEnvironment,
			summary:     fmt.Sprintf("Cloud policy trusts environment %q on %s, which does not exist; GitHub Actions auto-creates referenced environments with 0 reviewers on first workflow run.", envName, repo.FullName),
			remediation: fmt.Sprintf("Pre-create environment %q in %s with required reviewers, prevent_self_review=true, and a deployment_branch_policy locked to protected branches.", envName, repo.FullName),
		}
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
			remediation: fmt.Sprintf("Create environment %q in %s and lock reviewers + deployment_branch_policy.", envName, repo.FullName),
		}
	}

	env := ev.Value
	branchesLocked, branchUnverifiedReason := envRestrictsToReviewedRefs(repo, env)
	hasIndependentEnvReviewer := env.RequiredReviewersCount >= 1 && env.PreventSelfReview

	// Case 1: Deployed refs are strictly locked to PR-reviewed branches/tags!
	// Even with 0 manual environment click-approvers, no single writer can land
	// unreviewed code onto an allowed deployment ref.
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

	// Case 2: Deployment branch policy allows unreviewed branches AND environment
	// itself has 0 reviewers -> any repo writer pushes a feature branch and mints!
	if env.RequiredReviewersCount == 0 {
		return gateAssessment{
			outcome:     gateBroken,
			tier:        domain.TierSingleWriter,
			severity:    domain.SeverityCritical,
			defect:      domain.DefectEmptyEnvironmentGate,
			summary:     fmt.Sprintf("Cloud policy trusts environment:%s on %s, but GitHub environment %q has 0 required reviewers and allows unreviewed branches; any repo writer can push a branch and mint credentials.", envName, repo.FullName, envName),
			remediation: fmt.Sprintf("Configure >= 1 required reviewer with prevent_self_review=true on environment %q AND restrict deployment_branch_policy to protected branches.", envName),
		}
	}

	// Case 3: Reviewers configured, but `prevent_self_review: false` while unreviewed
	// branches can target the environment -> a compromised reviewer/writer self-approves!
	if !env.PreventSelfReview {
		return gateAssessment{
			outcome:     gateBroken,
			tier:        domain.TierSingleWriter,
			severity:    domain.SeverityHigh,
			defect:      domain.DefectSelfReviewEnvironment,
			summary:     fmt.Sprintf("GitHub environment %q on %s has prevent_self_review=false and allows unreviewed branches; a writer in the reviewer group can push a rogue workflow branch and approve their own deployment.", envName, repo.FullName),
			remediation: fmt.Sprintf("Enable prevent_self_review on environment %q and restrict deployment_branch_policy to protected branches.", envName),
		}
	}

	// Case 4: Independent environment reviewer + prevent_self_review=true, BUT
	// `deployment_branch_policy` allows arbitrary/unprotected feature branches!
	return gateAssessment{
		outcome:     gateBroken,
		tier:        domain.TierReviewedGate,
		severity:    domain.SeverityMedium,
		defect:      domain.DefectUnrestrictedEnvBranches,
		summary:     fmt.Sprintf("GitHub environment %q on %s enforces independent review, but deployment_branch_policy allows unprotected branches; a writer can queue unreviewed workflow YAML from a feature branch for approval.", envName, repo.FullName),
		remediation: fmt.Sprintf("Restrict deployment_branch_policy on environment %q to protected branches (e.g. %s).", envName, defaultBranchOrMain(repo)),
	}
}

func envRestrictsToReviewedRefs(repo domain.RepoGovernance, env domain.EnvironmentConfig) (bool, string) {
	switch env.BranchPolicyMode {
	case "", domain.EnvBranchPolicyAllBranches:
		return false, ""
	case domain.EnvBranchPolicyProtectedBranches:
		// ProtectedBranches in GitHub allows ANY branch that has a branch protection
		// rule — we must verify that protected branches actually enforce >= 1 review!
		defBr := defaultBranchOrMain(repo)
		res := evaluateBranchGate(repo, defBr)
		if res.outcome == gateUnverified {
			return false, res.summary
		}
		if res.outcome != gateVerified {
			return false, ""
		}
		for br, ev := range repo.Branches {
			if ev.IsUnverified() {
				return false, ev.Reason
			}
			if ev.IsVerified() && ev.Value.Protected && !ev.Value.EnforcesIndependentReview() {
				return false, ""
			}
			_ = br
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
				if strings.ContainsAny(p.Pattern, "*?") {
					// Wildcard custom branch policy (e.g. `release/*`): must be covered by a reviewed pattern ruleset!
					probe := strings.NewReplacer("*", "probe", "?", "1").Replace(p.Pattern)
					res := evaluateBranchGate(repo, probe)
					if res.outcome == gateUnverified {
						return false, res.summary
					}
					if res.outcome != gateVerified {
						return false, ""
					}
				} else {
					res := evaluateBranchGate(repo, p.Pattern)
					if res.outcome == gateUnverified {
						return false, res.summary
					}
					if res.outcome != gateVerified {
						return false, ""
					}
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

func checkPublicPRTargetWorkflow(repo domain.RepoGovernance) (string, bool, string) {
	if repo.Private {
		return "", false, ""
	}
	if repo.Workflows.IsUnverified() {
		return "", false, repo.Workflows.Reason
	}
	if !repo.Workflows.IsVerified() {
		return "", false, ""
	}
	for _, wf := range repo.Workflows.Value {
		if wf.HasPullRequestTarget && wf.GrantsIDTokenWrite {
			return wf.Path, true, ""
		}
	}
	return "", false, ""
}
