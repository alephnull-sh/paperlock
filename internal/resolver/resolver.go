package resolver

import (
	"fmt"
	"strings"
	"time"

	"github.com/alephnull-sh/paperlock/internal/domain"
	githuboidc "github.com/alephnull-sh/paperlock/internal/oidc/github"
	"github.com/alephnull-sh/paperlock/internal/policy"
)

// Evaluate compiles and evaluates all CloudIdentities against a GitHubSnapshot,
// producing a deterministic `paperlock.report.v1` Report.
func Evaluate(identities []domain.CloudIdentity, snapshot domain.GitHubSnapshot, opts Options) (*domain.Report, error) {
	now := opts.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}

	report := &domain.Report{
		SchemaVersion: domain.ReportSchemaV1,
		GeneratedAt:   now,
		Results:       make([]domain.IdentityResult, 0, len(identities)),
	}

	referencedRepos := make(map[string]struct{})
	hasUnverified := false

	for _, id := range identities {
		if strings.TrimSpace(id.UnverifiedReason) != "" {
			hasUnverified = true
			f := domain.Finding{
				IdentityID:     id.ID,
				IdentityName:   id.Name,
				Provider:       id.Provider,
				RuleID:         "candidate",
				Class:          domain.ClassUnverified,
				Tier:           domain.TierUnverified,
				Severity:       domain.SeverityMedium,
				Defect:         domain.DefectUncomputedCandidate,
				Summary:        id.UnverifiedReason,
				Remediation:    "Resolve dynamic/computed attributes or grant missing cloud IAM visibility, then re-run paperlock.",
				SourceLocation: id.SourceLocation,
			}
			report.Results = append(report.Results, domain.IdentityResult{
				Identity:   id,
				WorstClass: domain.ClassUnverified,
				WorstTier:  domain.TierUnverified,
				Findings:   []domain.Finding{f},
			})
			report.Summary.TotalIdentities++
			report.Summary.UnverifiedCount++
			continue
		}

		rules, err := CompileIdentity(id)
		if err != nil {
			return nil, err
		}
		if len(rules) == 0 {
			continue
		}

		var idFindings []domain.Finding
		for _, r := range rules {
			if r.Disabled() {
				continue
			}
			ruleFindings := evaluateRule(id, r, snapshot, opts, referencedRepos)
			for i := range ruleFindings {
				ruleFindings[i].Gated = shouldGateFinding(ruleFindings[i], id.Privilege, opts)
				if ruleFindings[i].Class == domain.ClassUnverified {
					hasUnverified = true
				}
			}
			idFindings = append(idFindings, ruleFindings...)
		}
		if len(idFindings) == 0 {
			continue
		}

		wc, wt := worstClassAndTier(idFindings)
		idGated := false
		for _, f := range idFindings {
			if f.Gated {
				idGated = true
				report.Summary.GatedFindingsCount++
			}
		}

		report.Results = append(report.Results, domain.IdentityResult{
			Identity:   id,
			WorstClass: wc,
			WorstTier:  wt,
			Gated:      idGated,
			Findings:   idFindings,
		})

		report.Summary.TotalIdentities++
		switch wc {
		case domain.ClassVerified:
			report.Summary.VerifiedIdentities++
		case domain.ClassPaperLock:
			report.Summary.PaperLockCount++
		case domain.ClassForeignTrust:
			report.Summary.ForeignTrustCount++
		case domain.ClassBroadTrust:
			if idGated {
				report.Summary.ExposedBroadCount++
			} else {
				report.Summary.BenignBroadCount++
			}
		case domain.ClassUnverified:
			report.Summary.UnverifiedCount++
		}
	}

	report.Summary.ReferencedRepoCount = len(referencedRepos)
	switch {
	case report.Summary.GatedFindingsCount > 0:
		report.ExitCode = 1
	case hasUnverified:
		report.ExitCode = 2
	default:
		report.ExitCode = 0
	}
	return report, nil
}

func evaluateRule(
	id domain.CloudIdentity,
	rule policy.CompiledRule,
	snapshot domain.GitHubSnapshot,
	opts Options,
	referencedRepos map[string]struct{},
) []domain.Finding {
	hints := rule.Hints()
	auds := hints.Audiences
	if len(auds) == 0 {
		auds = []string{"sts.amazonaws.com"}
	}

	// Step 0: Check AWS OIDC Provider ClientIDList vs trust policy audience mismatch first.
	if hints.AudienceMismatchReason != "" {
		return []domain.Finding{buildFinding(id, rule, domain.ClassPaperLock, domain.TierClaimDrift, domain.SeverityHigh,
			domain.DefectMissingAudience, "", "aud",
			hints.AudienceMismatchReason,
			"Align the IAM role trust policy `aud` condition with a client ID registered on the AWS IAM OIDC Provider (`sts.amazonaws.com`).",
			nil)}
	}

	// Step 1: Probe compile/unsupported-expression status and Persona 0 open external reachability.
	extTok := githuboidc.SynthesizeToken(githuboidc.TokenParams{
		Owner:     "external-attacker-org",
		OwnerID:   999999901,
		Repo:      "untrusted-fork",
		RepoID:    999999902,
		Audiences: auds,
		Ref:       "refs/heads/main",
	})
	extAccepted, evalErr := rule.Evaluate(extTok)
	if evalErr != nil {
		return []domain.Finding{unverifiedFinding(id, rule, "", domain.DefectUnsupportedExpression, evalErr.Error())}
	}
	if extAccepted {
		defect := domain.DefectOpenSubject
		summary := "Cloud trust rule accepts an OIDC token from any arbitrary GitHub repository on the internet."
		if len(hints.VacuousKeys) > 0 {
			defect = domain.DefectVacuousForAllValues
			summary = fmt.Sprintf("Cloud trust rule uses vacuous condition operator (e.g. ForAllValues/IfExists on %s), allowing external tokens that omit the claim.", strings.Join(hints.VacuousKeys, ", "))
		}
		return []domain.Finding{buildFinding(id, rule, domain.ClassPaperLock, domain.TierInternetReachable, domain.SeverityCritical, defect, "", "*", summary,
			"Enforce a non-vacuous StringEquals/eq check on `sub` (and `repository_id`) and `aud`.", makeWitness(domain.TierInternetReachable, extTok))}
	}

	var out []domain.Finding

	// Check missing or wildcarded audience enforcement.
	if hints.MissingAudienceCheck {
		summary := "Cloud trust rule omits an audience (`aud`) condition; tokens minted for other relying parties registered on the OIDC provider can assume this identity."
		if hints.LooseAudiencePattern != "" {
			summary = fmt.Sprintf("Cloud trust rule uses a wildcard audience pattern (%q), allowing tokens minted for unintended relying parties.", hints.LooseAudiencePattern)
		}
		out = append(out, buildFinding(id, rule, domain.ClassPaperLock, domain.TierSingleWriter, domain.SeverityHigh,
			domain.DefectMissingAudience, "", "aud",
			summary,
			"Enforce an exact StringEquals check on `token.actions.githubusercontent.com:aud` = `sts.amazonaws.com`.",
			nil))
	}

	// Check ForAllValues vacuous truth on secondary claims (e.g. `environment`) when `sub` is repo-scoped.
	if len(hints.VacuousKeys) > 0 {
		out = append(out, buildFinding(id, rule, domain.ClassPaperLock, domain.TierSingleWriter, domain.SeverityHigh,
			domain.DefectVacuousForAllValues, "", strings.Join(hints.VacuousKeys, ","),
			fmt.Sprintf("Cloud trust rule uses vacuous operator on %v without a Null=false or StringEquals guard; tokens omitting that claim bypass the condition.", hints.VacuousKeys),
			"Replace ForAllValues:StringEquals / *IfExists with standard StringEquals on single-valued OIDC claims.",
			nil))
	}

	selectors := hints.Selectors
	if len(selectors) == 0 {
		selectors = []policy.TargetSelector{{IsOpenSubject: true}}
	}

	for _, sel := range selectors {
		out = append(out, evaluateSelector(id, rule, sel, auds, hints.OpaqueConstraintReason, snapshot, opts, referencedRepos)...)
	}

	if len(out) == 0 {
		if hints.OpaqueConstraintReason != "" {
			return []domain.Finding{unverifiedFinding(id, rule, "", domain.DefectUnsupportedExpression,
				fmt.Sprintf("Cloud trust rule contains opaque policy constraint(s) (%s) that cannot be proven statically.", hints.OpaqueConstraintReason))}
		}
		out = append(out, buildFinding(id, rule, domain.ClassVerified, domain.TierReviewedGate, domain.SeverityInfo,
			domain.DefectNone, "", "", "Cloud trust rule requires reviewed GitHub governance.", "", nil))
	}
	return out
}

func evaluateSelector(
	id domain.CloudIdentity,
	rule policy.CompiledRule,
	sel policy.TargetSelector,
	auds []string,
	opaqueReason string,
	snapshot domain.GitHubSnapshot,
	opts Options,
	referencedRepos map[string]struct{},
) []domain.Finding {
	concreteWfRef := instantiateWorkflowRef(sel.WorkflowRef)
	wfOrg, wfRepo, wfAtRef := policy.ExtractRepoFromWorkflowRef(sel.WorkflowRef)
	if wfRepo != "" && !policy.ContainsWildcard(wfRepo) {
		referencedRepos[strings.ToLower(wfRepo)] = struct{}{}
	}

	// Check 1: Foreign / rogue GitHub org (`ExpectedOrgs` allowlist) on caller org OR called reusable workflow org.
	if sel.Org != "" && opts.isForeignOrg(sel.Org) {
		target := sel.Repo
		if target == "" {
			target = sel.Org + "/*"
		}
		return []domain.Finding{buildFinding(id, rule, domain.ClassForeignTrust, domain.TierInternetReachable, domain.SeverityCritical,
			domain.DefectForeignOrgTrust, target, sel.Org,
			fmt.Sprintf("Cloud identity trusts external GitHub organization %q outside expected org allowlist %v (potential rogue OIDC persistence).", sel.Org, opts.ExpectedOrgs),
			"Remove unrecognized Federated Identity Credentials or IAM trust statements and audit recent IAM control-plane write logs.",
			nil)}
	}
	if wfOrg != "" && !policy.ContainsWildcard(wfOrg) && opts.isForeignOrg(wfOrg) {
		target := wfRepo
		if target == "" {
			target = wfOrg + "/*"
		}
		return []domain.Finding{buildFinding(id, rule, domain.ClassForeignTrust, domain.TierInternetReachable, domain.SeverityCritical,
			domain.DefectForeignOrgTrust, target, sel.WorkflowRef,
			fmt.Sprintf("Cloud identity trusts reusable workflow in external GitHub organization %q outside expected org allowlist %v.", wfOrg, opts.ExpectedOrgs),
			"Pin `job_workflow_ref` exclusively to trusted internal organizations and constrain caller `repository` and `ref`.",
			nil)}
	}

	// Check 2: Unanchored org prefix (`repo:acme*` matching `repo:acme-external/exploit`).
	if sel.IsUnanchoredOrgPrefix && sel.Org != "" {
		evilOrgTok := githuboidc.SynthesizeToken(githuboidc.TokenParams{
			Owner:          sel.Org + "-external",
			OwnerID:        88888881,
			Repo:           "exploit",
			RepoID:         88888882,
			Audiences:      auds,
			Ref:            "refs/heads/main",
			JobWorkflowRef: concreteWfRef,
		})
		if ok, err := rule.Evaluate(evilOrgTok); err == nil && ok {
			return []domain.Finding{buildFinding(id, rule, domain.ClassPaperLock, domain.TierInternetReachable, domain.SeverityCritical,
				domain.DefectUnanchoredOrgPrefix, sel.RepoPattern, sel.RepoPattern,
				fmt.Sprintf("Wildcard pattern %q lacks a `/` org boundary and accepts external GitHub org %q.", sel.RepoPattern, sel.Org+"-external"),
				"Anchor the repository condition with an explicit `/` and `:` delimiter (e.g. `repo:org/repo:ref:refs/heads/main`).",
				makeWitness(domain.TierInternetReachable, evilOrgTok))}
		}
	}

	// Check 2b: Reusable workflow (`job_workflow_ref`) without caller repository pin (`sel.Repo == "" && sel.RepoID == 0`).
	if sel.WorkflowRef != "" && sel.Repo == "" && sel.RepoID == 0 && !sel.IsUnanchoredRepoPrefix {
		if findings, handled := evaluateUnpinnedCallerWorkflow(id, rule, sel, auds, concreteWfRef, wfOrg, wfRepo, snapshot); handled {
			return findings
		}
	}

	orgGovPtr := lookupVerifiedOrg(snapshot, sel.Org)

	// Check 3: Unanchored sibling repo prefix (`repo:acme/app*` matching `acme/app-sandbox`, including `repo:acme/app*:environment:prod`).
	if sel.IsUnanchoredRepoPrefix && sel.Org != "" {
		prefixBase := strings.TrimRight(strings.TrimPrefix(sel.RepoPattern, sel.Org+"/"), "*?")
		siblingName := prefixBase + "-sandbox"
		probeEnv := strings.NewReplacer("*", "unreviewed", "?", "1").Replace(sel.Environment)
		siblingTok := githuboidc.SynthesizeToken(githuboidc.TokenParams{
			Owner:          sel.Org,
			OwnerID:        resolveOwnerID(sel, orgGovPtr),
			Repo:           siblingName,
			RepoID:         77777771,
			Audiences:      auds,
			Ref:            sampleRefOrUnreviewed(sel.Ref),
			Environment:    probeEnv,
			JobWorkflowRef: concreteWfRef,
			OrgGov:         orgGovPtr,
		})
		if ok, err := rule.Evaluate(siblingTok); err == nil && ok {
			return []domain.Finding{buildFinding(id, rule, domain.ClassPaperLock, domain.TierAnyOrgRepo, domain.SeverityHigh,
				domain.DefectUnanchoredRepoPrefix, sel.RepoPattern, sel.RepoPattern,
				fmt.Sprintf("Unanchored repository wildcard %q matches sibling repositories such as `%s/%s` (where repo writers control their own branches and environments).", sel.RepoPattern, sel.Org, siblingName),
				fmt.Sprintf("Anchor the repository name before `:` (`repo:%s/%s:ref:refs/heads/main`) so sibling repositories sharing the prefix cannot match.", sel.Org, prefixBase),
				makeWitness(domain.TierAnyOrgRepo, siblingTok))}
		}
	}

	// Check 4: GitHub OIDC Custom Properties governance (`values_editable_by`).
	if len(sel.CustomProperties) > 0 && sel.Org != "" {
		if propFinding, handled := checkCustomPropertiesGate(id, rule, sel, auds, concreteWfRef, snapshot, orgGovPtr); handled {
			return []domain.Finding{propFinding}
		}
	}

	// Check 5: Org-wide wildcard (`repo:acme/*` without concrete repo pin).
	if sel.IsOrgWildcard && sel.Repo == "" && sel.RepoID == 0 {
		canaryEnv := strings.NewReplacer("*", "unreviewed", "?", "1").Replace(sel.Environment)
		canaryTok := githuboidc.SynthesizeToken(githuboidc.TokenParams{
			Owner:            sel.Org,
			OwnerID:          resolveOwnerID(sel, orgGovPtr),
			Repo:             "paperlock-canary-repo",
			RepoID:           77777779,
			Audiences:        auds,
			Ref:              sampleRefOrMain(sel.Ref),
			Environment:      canaryEnv,
			JobWorkflowRef:   concreteWfRef,
			CustomProperties: sel.CustomProperties,
			OrgGov:           orgGovPtr,
		})
		if ok, err := rule.Evaluate(canaryTok); err == nil && ok {
			if len(sel.CustomProperties) > 0 {
				if sel.IsBranchWildcard || (sel.Environment == "" && sel.Ref == "") || sel.IsEnvWildcard {
					return []domain.Finding{buildFinding(id, rule, domain.ClassBroadTrust, domain.TierSingleWriter, severityForBroad(id.Privilege),
						domain.DefectRepoBranchWildcard, sel.Org+"/*", formatCustomProps(sel.CustomProperties),
						fmt.Sprintf("Cloud rule restricts to org-managed custom property (%s), but allows any unreviewed branch across matching repositories.", formatCustomProps(sel.CustomProperties)),
						"Combine the OIDC custom property check with a protected branch (`ref:refs/heads/main`) or reviewed environment condition.",
						makeWitness(domain.TierSingleWriter, canaryTok))}
				}
				if opaqueReason != "" {
					return []domain.Finding{unverifiedFinding(id, rule, sel.Org+"/*", domain.DefectUnsupportedExpression,
						fmt.Sprintf("Cloud trust rule contains opaque policy constraint(s) (%s) that cannot be proven statically.", opaqueReason))}
				}
				return []domain.Finding{buildFinding(id, rule, domain.ClassVerified, domain.TierReviewedGate, domain.SeverityInfo,
					domain.DefectNone, sel.Org+"/*", formatCustomProps(sel.CustomProperties),
					"Org-managed OIDC custom property is restricted to organization admins.", "", nil)}
			}
			if sel.Environment != "" {
				// `repo:acme/*:environment:prod`: any sandbox repo admin/writer in the org can define their own `prod` environment with 0 reviewers!
				return []domain.Finding{buildFinding(id, rule, domain.ClassPaperLock, domain.TierAnyOrgRepo, domain.SeverityHigh,
					domain.DefectOrgWildcard, sel.Org+"/*", "environment:"+sel.Environment,
					fmt.Sprintf("Cloud identity trusts environment %q across every repository in org %q (`%s/*`); environments are repository-scoped, so any sandbox repository can create an unreviewed %q environment and mint credentials.", sel.Environment, sel.Org, sel.Org, sel.Environment),
					"Bind environment trusts to explicit repositories and numeric `repository_id` values.",
					makeWitness(domain.TierAnyOrgRepo, canaryTok))}
			}
			return []domain.Finding{buildFinding(id, rule, domain.ClassBroadTrust, domain.TierAnyOrgRepo, severityForOrgWildcard(id.Privilege),
				domain.DefectOrgWildcard, sel.Org+"/*", sel.Org+"/*",
				fmt.Sprintf("Cloud identity trusts any repository in GitHub org %q (`%s/*`); a writer on any sandbox or internal repo can mint credentials.", sel.Org, sel.Org),
				"Scope the trust rule to explicit repositories and numeric `repository_id` values.",
				makeWitness(domain.TierAnyOrgRepo, canaryTok))}
		}
	}

	// Check 6: Resolve concrete target repository in GitHubSnapshot.
	repoEv, found := resolveRepoInSnapshot(snapshot, sel)
	targetLabel := sel.Repo
	if targetLabel == "" && sel.RepoID > 0 {
		targetLabel = fmt.Sprintf("repo_id:%d", sel.RepoID)
	}
	if targetLabel != "" {
		referencedRepos[strings.ToLower(targetLabel)] = struct{}{}
	}

	if !found {
		if opaqueReason != "" && targetLabel == "" {
			return []domain.Finding{unverifiedFinding(id, rule, "", domain.DefectUnsupportedExpression,
				fmt.Sprintf("Cloud trust rule contains opaque policy constraint(s) (%s) that prevented static target extraction.", opaqueReason))}
		}
		return []domain.Finding{unverifiedFinding(id, rule, targetLabel, domain.DefectInsufficientGitHubPerms,
			fmt.Sprintf("GitHub repository %q was not present in the governance snapshot", targetLabel))}
	}
	if repoEv.IsUnverified() {
		reason := repoEv.Reason
		if reason == "" {
			reason = fmt.Sprintf("unable to read GitHub repository %q", targetLabel)
		}
		return []domain.Finding{unverifiedFinding(id, rule, targetLabel, domain.DefectInsufficientGitHubPerms, reason)}
	}
	if repoEv.IsMissing() {
		if !sel.HasImmutableIDPin {
			return []domain.Finding{buildFinding(id, rule, domain.ClassPaperLock, domain.TierOrphanedTrust, domain.SeverityCritical,
				domain.DefectDeletedMutableTarget, targetLabel, targetLabel,
				fmt.Sprintf("Cloud trust rule references non-existent GitHub repository %q by mutable name without `repository_id` pinning; recreating the repo (or claiming a renamed org) grants immediate access.", targetLabel),
				"Delete orphaned trust rule immediately, or bind active trusts to numeric `repository_id`.",
				nil)}
		}
		return []domain.Finding{buildFinding(id, rule, domain.ClassPaperLock, domain.TierOrphanedTrust, domain.SeverityMedium,
			domain.DefectOrphanedDeletedTarget, targetLabel, targetLabel,
			fmt.Sprintf("Cloud trust rule references deleted GitHub repository %q (pinned by numeric ID); dead trust surface should be removed.", targetLabel),
			"Remove orphaned cloud trust statement or federated credential.",
			nil)}
	}

	repoGov := repoEv.Value
	referencedRepos[strings.ToLower(repoGov.FullName)] = struct{}{}
	if orgGovPtr == nil {
		orgGovPtr = lookupVerifiedOrg(snapshot, repoGov.Owner)
	}
	if opts.isForeignOrg(repoGov.Owner) {
		return []domain.Finding{buildFinding(id, rule, domain.ClassForeignTrust, domain.TierInternetReachable, domain.SeverityCritical,
			domain.DefectForeignOrgTrust, repoGov.FullName, repoGov.Owner,
			fmt.Sprintf("Cloud identity trusts repository %q owned by external org %q outside expected org allowlist %v.", repoGov.FullName, repoGov.Owner, opts.ExpectedOrgs),
			"Remove unrecognized federated trust and audit IAM modification history.",
			nil)}
	}
	if repoGov.Archived {
		return []domain.Finding{buildFinding(id, rule, domain.ClassPaperLock, domain.TierOrphanedTrust, domain.SeverityLow,
			domain.DefectOrphanedArchivedRepo, repoGov.FullName, "archived",
			fmt.Sprintf("Cloud identity still trusts archived GitHub repository %q.", repoGov.FullName),
			"Remove federated trust for archived repositories.",
			nil)}
	}

	// Verify OIDC custom `sub` template visibility before evaluating subject-dependent rules.
	subTmplEv := githuboidc.ResolveSubjectTemplate(&repoGov, orgGovPtr)
	if subTmplEv.IsUnverified() {
		return []domain.Finding{unverifiedFinding(id, rule, repoGov.FullName, domain.DefectInsufficientGitHubPerms,
			fmt.Sprintf("OIDC custom subject template for %s is unverified: %s", repoGov.FullName, subTmplEv.Reason))}
	}

	return evaluateRepoPersonas(id, rule, sel, auds, concreteWfRef, wfRepo, wfAtRef, opaqueReason, snapshot, repoGov, orgGovPtr)
}

func evaluateUnpinnedCallerWorkflow(
	id domain.CloudIdentity,
	rule policy.CompiledRule,
	sel policy.TargetSelector,
	auds []string,
	concreteWfRef string,
	wfOrg, wfRepo string,
	snapshot domain.GitHubSnapshot,
) ([]domain.Finding, bool) {
	// 1. If caller organization is not constrained (`sel.Org == ""` and `sel.OwnerID == 0`),
	// check whether an external repository on the internet can invoke the reusable workflow!
	if sel.Org == "" && sel.OwnerID == 0 {
		extCallerTok := githuboidc.SynthesizeToken(githuboidc.TokenParams{
			Owner:          "external-attacker-org",
			OwnerID:        999999901,
			Repo:           "untrusted-caller",
			RepoID:         999999902,
			Audiences:      auds,
			Ref:            sampleRefOrUnreviewed(sel.Ref),
			Environment:    strings.NewReplacer("*", "unreviewed", "?", "1").Replace(sel.Environment),
			JobWorkflowRef: concreteWfRef,
		})
		if ok, err := rule.Evaluate(extCallerTok); err == nil && ok {
			// External orgs can invoke a reusable workflow whenever the workflow's repository is public.
			if wfRepo != "" && !policy.ContainsWildcard(wfRepo) {
				wfEv, found := snapshot.LookupRepo(wfRepo)
				if !found || wfEv.IsUnverified() {
					reason := fmt.Sprintf("reusable workflow repository %q visibility could not be verified while caller repository is unconstrained", wfRepo)
					if found && wfEv.Reason != "" {
						reason = wfEv.Reason
					}
					return []domain.Finding{unverifiedFinding(id, rule, wfRepo, domain.DefectInsufficientGitHubPerms, reason)}, true
				}
				if wfEv.IsVerified() && !wfEv.Value.Private {
					return []domain.Finding{buildFinding(id, rule, domain.ClassPaperLock, domain.TierInternetReachable, domain.SeverityCritical,
						domain.DefectUnconstrainedWorkflowCaller, wfRepo, sel.WorkflowRef,
						fmt.Sprintf("Cloud policy pins `job_workflow_ref` to public repository %s (%s) without constraining caller `repository` or `sub`; any external GitHub user can call this reusable workflow and mint credentials.", wfRepo, sel.WorkflowRef),
						"Pin `sub` / `repository` / `repository_owner_id` so external repositories cannot invoke the reusable workflow to assume this identity.",
						makeWitness(domain.TierInternetReachable, extCallerTok))}, true
				}
			} else {
				// Wildcarded reusable workflow path with no caller org constraint!
				return []domain.Finding{buildFinding(id, rule, domain.ClassPaperLock, domain.TierInternetReachable, domain.SeverityCritical,
					domain.DefectUnconstrainedWorkflowCaller, sel.WorkflowRef, sel.WorkflowRef,
					fmt.Sprintf("Cloud policy pins wildcard `job_workflow_ref` (%s) without constraining caller `repository` or `repository_owner`.", sel.WorkflowRef),
					"Constrain caller `repository` (or `repository_id`) and protected caller `ref` alongside `job_workflow_ref`.",
					makeWitness(domain.TierInternetReachable, extCallerTok))}, true
			}
		}
	}

	// 2. Intra-org unreviewed caller repository probe (`acme/paperlock-unreviewed-caller` on an unreviewed branch).
	callerOrg := sel.Org
	if callerOrg == "" {
		callerOrg = wfOrg
	}
	if callerOrg == "" || policy.ContainsWildcard(callerOrg) {
		callerOrg = "acme"
	}
	orgGovPtr := lookupVerifiedOrg(snapshot, callerOrg)
	intraCallerTok := githuboidc.SynthesizeToken(githuboidc.TokenParams{
		Owner:            callerOrg,
		OwnerID:          resolveOwnerID(sel, orgGovPtr),
		Repo:             "paperlock-unreviewed-caller",
		RepoID:           77777775,
		Audiences:        auds,
		Ref:              "refs/heads/paperlock-unreviewed-branch",
		Environment:      strings.NewReplacer("*", "unreviewed", "?", "1").Replace(sel.Environment),
		JobWorkflowRef:   concreteWfRef,
		CustomProperties: sel.CustomProperties,
		OrgGov:           orgGovPtr,
	})
	if ok, err := rule.Evaluate(intraCallerTok); err == nil && ok {
		return []domain.Finding{buildFinding(id, rule, domain.ClassPaperLock, domain.TierAnyOrgRepo, domain.SeverityHigh,
			domain.DefectUnconstrainedWorkflowCaller, callerOrg+"/*", sel.WorkflowRef,
			fmt.Sprintf("Cloud policy pins reusable workflow %q without constraining caller `repository` and caller `ref`; a writer on any repository in %q can call this workflow from an unreviewed branch and mint credentials.", sel.WorkflowRef, callerOrg),
			"Add explicit caller `repository` (or `repository_id`) and protected caller `ref` (`refs/heads/main`) conditions alongside `job_workflow_ref`.",
			makeWitness(domain.TierAnyOrgRepo, intraCallerTok))}, true
	}

	// Even if caller `ref == refs/heads/main` was required alongside org-wide caller, any sandbox repo in the org can have an unprotected `main` branch!
	intraMainCallerTok := githuboidc.SynthesizeToken(githuboidc.TokenParams{
		Owner:            callerOrg,
		OwnerID:          resolveOwnerID(sel, orgGovPtr),
		Repo:             "paperlock-sandbox-caller",
		RepoID:           77777776,
		Audiences:        auds,
		Ref:              sampleRefOrMain(sel.Ref),
		Environment:      strings.NewReplacer("*", "unreviewed", "?", "1").Replace(sel.Environment),
		JobWorkflowRef:   concreteWfRef,
		CustomProperties: sel.CustomProperties,
		OrgGov:           orgGovPtr,
	})
	if ok, err := rule.Evaluate(intraMainCallerTok); err == nil && ok && len(sel.CustomProperties) == 0 {
		return []domain.Finding{buildFinding(id, rule, domain.ClassPaperLock, domain.TierAnyOrgRepo, domain.SeverityHigh,
			domain.DefectUnconstrainedWorkflowCaller, callerOrg+"/*", sel.WorkflowRef,
			fmt.Sprintf("Cloud policy pins reusable workflow %q across any caller repository in %q; a writer on an unprotected repository in %q can call the workflow from its default branch without review.", sel.WorkflowRef, callerOrg, callerOrg),
			"Restrict caller `repository` / `repository_id` to repositories with enforced pull-request review rulesets (or gate via an org-admin-locked custom property).",
			makeWitness(domain.TierAnyOrgRepo, intraMainCallerTok))}, true
	}

	return nil, false
}

func evaluateRepoPersonas(
	id domain.CloudIdentity,
	rule policy.CompiledRule,
	sel policy.TargetSelector,
	auds []string,
	concreteWfRef string,
	wfRepo string,
	wfAtRef string,
	opaqueReason string,
	snapshot domain.GitHubSnapshot,
	repoGov domain.RepoGovernance,
	orgGov *domain.OrgGovernance,
) []domain.Finding {
	props := mergedRepoProps(repoGov, sel.CustomProperties)
	defBranch := defaultBranchOrMain(repoGov)

	// Step A: Public repository fork reachability (Persona 0: `internet-reachable` via `pull_request_target` / `workflow_run`).
	if !repoGov.Private {
		exposures, wfUnverified := findPublicForkOIDCExposures(repoGov)
		for _, exp := range exposures {
			prtTok := githuboidc.SynthesizeToken(githuboidc.TokenParams{
				Owner:            repoGov.Owner,
				OwnerID:          repoGov.OwnerID,
				Repo:             repoGov.Name,
				RepoID:           repoGov.ID,
				Audiences:        auds,
				Ref:              "refs/heads/" + defBranch,
				Environment:      exp.environment,
				EventName:        exp.trigger,
				WorkflowPath:     exp.workflowPath,
				WorkflowRef:      "refs/heads/" + defBranch,
				JobWorkflowRef:   concreteWfRef,
				CustomProperties: props,
				RepoGov:          &repoGov,
				OrgGov:           orgGov,
			})
			if ok, err := rule.Evaluate(prtTok); err == nil && ok {
				cls := domain.ClassBroadTrust
				if sel.HasSpecificGateIntent() {
					cls = domain.ClassPaperLock
				}
				return []domain.Finding{buildFinding(id, rule, cls, domain.TierInternetReachable, domain.SeverityCritical,
					domain.DefectPublicPRTargetOIDC, repoGov.FullName, exp.workflowPath,
					fmt.Sprintf("Public repository %s workflow %q triggers on `%s` with `id-token: write` without a human-reviewed environment gate, minting base-branch OIDC tokens (%s) accepted by this cloud identity.", repoGov.FullName, exp.workflowPath, exp.trigger, prtTok.Subject),
					fmt.Sprintf("Remove `id-token: write` from `%s` workflows or isolate OIDC jobs behind a GitHub Environment with >= 1 required reviewer.", exp.trigger),
					makeWitness(domain.TierInternetReachable, prtTok))}
			}
		}
		if wfUnverified != "" {
			return []domain.Finding{unverifiedFinding(id, rule, repoGov.FullName, domain.DefectInsufficientGitHubPerms, wfUnverified)}
		}
	}

	// Step B: Claim-drift detection (custom OIDC `sub` template `include_claim_keys` or `@id` format mismatch).
	intendedTok := synthesizeIntendedToken(sel, auds, concreteWfRef, repoGov, orgGov, props, githuboidc.SubjectModeAuto)
	intendedOK, err := rule.Evaluate(intendedTok)
	if err != nil {
		return []domain.Finding{unverifiedFinding(id, rule, repoGov.FullName, domain.DefectUnsupportedExpression, err.Error())}
	}
	if !intendedOK {
		defaultTok := synthesizeIntendedToken(sel, auds, concreteWfRef, repoGov, orgGov, props, githuboidc.SubjectModeForceDefault)
		if defOK, _ := rule.Evaluate(defaultTok); defOK {
			return []domain.Finding{buildFinding(id, rule, domain.ClassPaperLock, domain.TierClaimDrift, domain.SeverityHigh,
				domain.DefectCustomSubTemplateDrift, repoGov.FullName, intendedTok.Subject,
				fmt.Sprintf("Cloud policy expects default subject %q, which disagrees with %s's custom OIDC `sub` claim template (%q).", defaultTok.Subject, repoGov.FullName, intendedTok.Subject),
				"Align the cloud trust rule with the repository or organization custom OIDC `include_claim_keys` template.",
				nil)}
		}
		immTok := synthesizeIntendedToken(sel, auds, concreteWfRef, repoGov, orgGov, props, githuboidc.SubjectModeForceImmutable)
		if immOK, _ := rule.Evaluate(immTok); immOK {
			return []domain.Finding{buildFinding(id, rule, domain.ClassPaperLock, domain.TierClaimDrift, domain.SeverityHigh,
				domain.DefectCustomSubTemplateDrift, repoGov.FullName, intendedTok.Subject,
				fmt.Sprintf("Cloud policy expects immutable `@id` subject %q, while %s's current OIDC subject template emits %q.", immTok.Subject, repoGov.FullName, intendedTok.Subject),
				"Match `sub` against the repository's active OIDC subject template and pin numeric `repository_id` as a separate claim condition.",
				nil)}
		}
	}

	// Step B2: Wildcarded environment (`environment:prod*`) trap -> GitHub auto-creates `prod-unreviewed` with 0 protection rules!
	if sel.IsEnvWildcard && sel.Environment != "" {
		wildEnvName := strings.NewReplacer("*", "unreviewed", "?", "1").Replace(sel.Environment)
		wildEnvTok := githuboidc.SynthesizeToken(githuboidc.TokenParams{
			Owner:            repoGov.Owner,
			OwnerID:          repoGov.OwnerID,
			Repo:             repoGov.Name,
			RepoID:           repoGov.ID,
			Audiences:        auds,
			Ref:              "refs/heads/paperlock-unreviewed-branch",
			Environment:      wildEnvName,
			JobWorkflowRef:   concreteWfRef,
			CustomProperties: props,
			RepoGov:          &repoGov,
			OrgGov:           orgGov,
		})
		if ok, _ := rule.Evaluate(wildEnvTok); ok {
			return []domain.Finding{buildFinding(id, rule, domain.ClassPaperLock, domain.TierSingleWriter, domain.SeverityCritical,
				domain.DefectWildcardEnvironment, repoGov.FullName, "environment:"+sel.Environment,
				fmt.Sprintf("Cloud policy uses wildcard environment pattern %q on %s; any repo writer can push a workflow referencing %q, which GitHub Actions auto-creates with 0 reviewers.", sel.Environment, repoGov.FullName, wildEnvName),
				"Replace `StringLike` / wildcard matching on `environment` with an exact `StringEquals` environment name pre-created with required reviewers or locked deployment branches.",
				makeWitness(domain.TierSingleWriter, wildEnvTok))}
		}
	}

	// Step C: Arbitrary unreviewed branch probe (`refs/heads/paperlock-unreviewed-branch` without environment).
	unrevBranchTok := githuboidc.SynthesizeToken(githuboidc.TokenParams{
		Owner:            repoGov.Owner,
		OwnerID:          repoGov.OwnerID,
		Repo:             repoGov.Name,
		RepoID:           repoGov.ID,
		Audiences:        auds,
		Ref:              "refs/heads/paperlock-unreviewed-branch",
		JobWorkflowRef:   concreteWfRef,
		CustomProperties: props,
		RepoGov:          &repoGov,
		OrgGov:           orgGov,
	})
	if ok, _ := rule.Evaluate(unrevBranchTok); ok {
		if sel.WorkflowRef != "" {
			return []domain.Finding{buildFinding(id, rule, domain.ClassPaperLock, domain.TierSingleWriter, domain.SeverityCritical,
				domain.DefectUnconstrainedWorkflowCaller, repoGov.FullName, sel.WorkflowRef,
				fmt.Sprintf("Cloud policy pins `job_workflow_ref` (%s) on %s without constraining caller `ref` or `environment`; any repo writer can call that reusable workflow from an unreviewed feature branch.", sel.WorkflowRef, repoGov.FullName),
				fmt.Sprintf("Require caller `ref` = `refs/heads/%s` (or a reviewed `environment`) alongside `job_workflow_ref`.", defBranch),
				makeWitness(domain.TierSingleWriter, unrevBranchTok))}
		}
		if sel.HasSpecificGateIntent() {
			return []domain.Finding{buildFinding(id, rule, domain.ClassPaperLock, domain.TierSingleWriter, domain.SeverityCritical,
				domain.DefectUnprotectedBranch, repoGov.FullName, "refs/heads/*",
				fmt.Sprintf("Cloud policy intended a narrower gate on %s, but evaluates to ALLOW for an unreviewed feature branch.", repoGov.FullName),
				"Tighten `sub`, `ref`, or `environment` conditions so arbitrary feature branches cannot match.",
				makeWitness(domain.TierSingleWriter, unrevBranchTok))}
		}
		return []domain.Finding{buildFinding(id, rule, domain.ClassBroadTrust, domain.TierSingleWriter, severityForBroad(id.Privilege),
			domain.DefectRepoBranchWildcard, repoGov.FullName, "refs/heads/*",
			fmt.Sprintf("Cloud identity allows any branch on %s (`refs/heads/*`); any single repo writer can push a branch and mint credentials without review.", repoGov.FullName),
			fmt.Sprintf("If this identity is mutating or production, restrict trust to `environment:prod` or protected `ref:refs/heads/%s`.", defBranch),
			makeWitness(domain.TierSingleWriter, unrevBranchTok))}
	}

	// Step D: Private-repo `pull_request` trust probe.
	if sel.AllowsPullRequest {
		privPRTok := githuboidc.SynthesizeToken(githuboidc.TokenParams{
			Owner:            repoGov.Owner,
			OwnerID:          repoGov.OwnerID,
			Repo:             repoGov.Name,
			RepoID:           repoGov.ID,
			Audiences:        auds,
			Ref:              "refs/pull/1/merge",
			EventName:        "pull_request",
			JobWorkflowRef:   concreteWfRef,
			CustomProperties: props,
			RepoGov:          &repoGov,
			OrgGov:           orgGov,
		})
		if ok, _ := rule.Evaluate(privPRTok); ok {
			return []domain.Finding{buildFinding(id, rule, domain.ClassBroadTrust, domain.TierSingleWriter, severityForBroad(id.Privilege),
				domain.DefectPullRequestTrust, repoGov.FullName, "pull_request",
				fmt.Sprintf("Cloud identity trusts `pull_request` events on private repo %s; any contributor can open a PR with modified workflow steps to mint credentials before review.", repoGov.FullName),
				"Limit `pull_request` OIDC roles strictly to read-only plan permissions, and isolate apply/mutating roles behind reviewed environments.",
				makeWitness(domain.TierSingleWriter, privPRTok))}
		}
	}

	// Step E: Specific Environment gate (`environment:<name>`).
	if sel.Environment != "" && !sel.IsEnvWildcard {
		envBranchProbe := githuboidc.SynthesizeToken(githuboidc.TokenParams{
			Owner:            repoGov.Owner,
			OwnerID:          repoGov.OwnerID,
			Repo:             repoGov.Name,
			RepoID:           repoGov.ID,
			Audiences:        auds,
			Ref:              "refs/heads/paperlock-unreviewed-branch",
			Environment:      sel.Environment,
			JobWorkflowRef:   concreteWfRef,
			CustomProperties: props,
			RepoGov:          &repoGov,
			OrgGov:           orgGov,
		})
		envMainProbe := githuboidc.SynthesizeToken(githuboidc.TokenParams{
			Owner:            repoGov.Owner,
			OwnerID:          repoGov.OwnerID,
			Repo:             repoGov.Name,
			RepoID:           repoGov.ID,
			Audiences:        auds,
			Ref:              "refs/heads/" + defBranch,
			Environment:      sel.Environment,
			JobWorkflowRef:   concreteWfRef,
			CustomProperties: props,
			RepoGov:          &repoGov,
			OrgGov:           orgGov,
		})
		branchEnvAccepted, _ := rule.Evaluate(envBranchProbe)
		mainEnvAccepted, _ := rule.Evaluate(envMainProbe)
		if branchEnvAccepted || mainEnvAccepted {
			if !branchEnvAccepted && mainEnvAccepted && sel.Ref != "" && strings.HasPrefix(sel.Ref, "refs/heads/") {
				brGate := evaluateBranchGate(repoGov, sel.Ref)
				if brGate.outcome == gateVerified {
					if wfFinding, wfBad := verifyReusableWorkflowTargetRef(id, rule, sel, wfRepo, wfAtRef, snapshot); wfBad {
						return []domain.Finding{wfFinding}
					}
					if opaqueReason != "" {
						return []domain.Finding{unverifiedFinding(id, rule, repoGov.FullName, domain.DefectUnsupportedExpression,
							fmt.Sprintf("Cloud trust rule contains opaque policy constraint(s) (%s) that cannot be proven statically.", opaqueReason))}
					}
					return branchVerifiedOrStaleAdvisory(id, rule, repoGov, "environment:"+sel.Environment, brGate)
				}
			}

			envGate := evaluateEnvironmentGate(repoGov, sel.Environment)
			switch envGate.outcome {
			case gateUnverified:
				return []domain.Finding{unverifiedFinding(id, rule, repoGov.FullName, envGate.defect, envGate.summary)}
			case gateBroken:
				witnessTok := envBranchProbe
				if !branchEnvAccepted {
					witnessTok = envMainProbe
				}
				return []domain.Finding{buildFinding(id, rule, domain.ClassPaperLock, envGate.tier, envGate.severity,
					envGate.defect, repoGov.FullName, "environment:"+sel.Environment, envGate.summary, envGate.remediation,
					makeWitness(envGate.tier, witnessTok))}
			case gateAdvisory:
				if wfFinding, wfBad := verifyReusableWorkflowTargetRef(id, rule, sel, wfRepo, wfAtRef, snapshot); wfBad {
					return []domain.Finding{wfFinding}
				}
				if opaqueReason != "" {
					return []domain.Finding{unverifiedFinding(id, rule, repoGov.FullName, domain.DefectUnsupportedExpression,
						fmt.Sprintf("Cloud trust rule contains opaque policy constraint(s) (%s) that cannot be proven statically.", opaqueReason))}
				}
				return []domain.Finding{buildFinding(id, rule, domain.ClassBroadTrust, envGate.tier, envGate.severity,
					envGate.defect, repoGov.FullName, "environment:"+sel.Environment, envGate.summary, envGate.remediation, nil)}
			case gateVerified:
				if wfFinding, wfBad := verifyReusableWorkflowTargetRef(id, rule, sel, wfRepo, wfAtRef, snapshot); wfBad {
					return []domain.Finding{wfFinding}
				}
				if opaqueReason != "" {
					return []domain.Finding{unverifiedFinding(id, rule, repoGov.FullName, domain.DefectUnsupportedExpression,
						fmt.Sprintf("Cloud trust rule contains opaque policy constraint(s) (%s) that cannot be proven statically.", opaqueReason))}
				}
				return []domain.Finding{buildFinding(id, rule, domain.ClassVerified, domain.TierReviewedGate, domain.SeverityInfo,
					domain.DefectNone, repoGov.FullName, "environment:"+sel.Environment, envGate.summary, "", nil)}
			}
		}
	}

	// Step F: Tag ref gate (`refs/tags/...`).
	if strings.HasPrefix(sel.Ref, "refs/tags/") {
		probeTag := strings.NewReplacer("*", "0.0.1-probe", "?", "1").Replace(sel.Ref)
		tagTok := githuboidc.SynthesizeToken(githuboidc.TokenParams{
			Owner:            repoGov.Owner,
			OwnerID:          repoGov.OwnerID,
			Repo:             repoGov.Name,
			RepoID:           repoGov.ID,
			Audiences:        auds,
			Ref:              probeTag,
			RefType:          "tag",
			JobWorkflowRef:   concreteWfRef,
			CustomProperties: props,
			RepoGov:          &repoGov,
			OrgGov:           orgGov,
		})
		if ok, _ := rule.Evaluate(tagTok); ok {
			tagGate := evaluateTagGate(repoGov, sel.Ref)
			switch tagGate.outcome {
			case gateUnverified:
				return []domain.Finding{unverifiedFinding(id, rule, repoGov.FullName, tagGate.defect, tagGate.summary)}
			case gateBroken:
				return []domain.Finding{buildFinding(id, rule, domain.ClassPaperLock, tagGate.tier, tagGate.severity,
					tagGate.defect, repoGov.FullName, sel.Ref, tagGate.summary, tagGate.remediation,
					makeWitness(tagGate.tier, tagTok))}
			case gateVerified:
				if wfFinding, wfBad := verifyReusableWorkflowTargetRef(id, rule, sel, wfRepo, wfAtRef, snapshot); wfBad {
					return []domain.Finding{wfFinding}
				}
				if opaqueReason != "" {
					return []domain.Finding{unverifiedFinding(id, rule, repoGov.FullName, domain.DefectUnsupportedExpression,
						fmt.Sprintf("Cloud trust rule contains opaque policy constraint(s) (%s) that cannot be proven statically.", opaqueReason))}
				}
				return []domain.Finding{buildFinding(id, rule, domain.ClassVerified, domain.TierReviewedGate, domain.SeverityInfo,
					domain.DefectNone, repoGov.FullName, sel.Ref, tagGate.summary, "", nil)}
			}
		}
	}

	// Step G: Specific branch or pinned `job_workflow_ref` gate (`refs/heads/<branch>`).
	targetRef := sel.Ref
	if targetRef == "" {
		targetRef = "refs/heads/" + defBranch
	}
	wfPath := extractWorkflowPath(sel.WorkflowRef)
	probeRef := strings.NewReplacer("*", "probe", "?", "1").Replace(targetRef)
	branchTok := githuboidc.SynthesizeToken(githuboidc.TokenParams{
		Owner:            repoGov.Owner,
		OwnerID:          repoGov.OwnerID,
		Repo:             repoGov.Name,
		RepoID:           repoGov.ID,
		Audiences:        auds,
		Ref:              probeRef,
		WorkflowPath:     wfPath,
		WorkflowRef:      probeRef,
		JobWorkflowRef:   concreteWfRef,
		CustomProperties: props,
		RepoGov:          &repoGov,
		OrgGov:           orgGov,
	})
	if ok, _ := rule.Evaluate(branchTok); ok {
		brGate := evaluateBranchGate(repoGov, probeRef)
		scopeLabel := targetRef
		if sel.WorkflowRef != "" {
			scopeLabel = sel.WorkflowRef
		}
		switch brGate.outcome {
		case gateUnverified:
			return []domain.Finding{unverifiedFinding(id, rule, repoGov.FullName, brGate.defect, brGate.summary)}
		case gateBroken:
			return []domain.Finding{buildFinding(id, rule, domain.ClassPaperLock, brGate.tier, brGate.severity,
				brGate.defect, repoGov.FullName, scopeLabel, brGate.summary, brGate.remediation,
				makeWitness(brGate.tier, branchTok))}
		case gateVerified:
			if wfFinding, wfBad := verifyReusableWorkflowTargetRef(id, rule, sel, wfRepo, wfAtRef, snapshot); wfBad {
				return []domain.Finding{wfFinding}
			}
			if opaqueReason != "" {
				return []domain.Finding{unverifiedFinding(id, rule, repoGov.FullName, domain.DefectUnsupportedExpression,
					fmt.Sprintf("Cloud trust rule contains opaque policy constraint(s) (%s) that cannot be proven statically.", opaqueReason))}
			}
			return branchVerifiedOrStaleAdvisory(id, rule, repoGov, scopeLabel, brGate)
		}
	}

	// Fail-honest boundary: if no token probe matched (not even intendedTok) or
	// opaque policy constraints exist, NEVER return ClassVerified (`exit 0`).
	if opaqueReason != "" {
		return []domain.Finding{unverifiedFinding(id, rule, repoGov.FullName, domain.DefectUnsupportedExpression,
			fmt.Sprintf("Cloud trust rule contains opaque policy constraint(s) (%s) that cannot be proven statically.", opaqueReason))}
	}
	if !intendedOK {
		return []domain.Finding{unverifiedFinding(id, rule, repoGov.FullName, domain.DefectUnsupportedExpression,
			fmt.Sprintf("Cloud trust rule did not match any synthesized GitHub OIDC token for %s; policy contains unmodelled claim constraints or an unsatisfiable condition.", repoGov.FullName))}
	}

	return []domain.Finding{buildFinding(id, rule, domain.ClassVerified, domain.TierReviewedGate, domain.SeverityInfo,
		domain.DefectNone, repoGov.FullName, "", "No unreviewed actor persona satisfied this trust rule.", "", nil)}
}

func branchVerifiedOrStaleAdvisory(
	id domain.CloudIdentity,
	rule policy.CompiledRule,
	repoGov domain.RepoGovernance,
	scopeLabel string,
	brGate gateAssessment,
) []domain.Finding {
	if brGate.staleReviewWarning {
		return []domain.Finding{buildFinding(id, rule, domain.ClassBroadTrust, domain.TierSingleWriter, domain.SeverityLow,
			domain.DefectStaleReviewRetention, repoGov.FullName, scopeLabel,
			fmt.Sprintf("%s However, neither `dismiss_stale_reviews` nor `require_last_push_approval` is enabled; an author can push workflow edits to an already-approved PR before merging.", brGate.summary),
			fmt.Sprintf("Enable `dismiss_stale_reviews_on_push` or `require_last_push_approval` on %s.", repoGov.FullName),
			nil)}
	}
	return []domain.Finding{buildFinding(id, rule, domain.ClassVerified, domain.TierReviewedGate, domain.SeverityInfo,
		domain.DefectNone, repoGov.FullName, scopeLabel, brGate.summary, "", nil)}
}

// verifyReusableWorkflowTargetRef ensures that when a caller repository invokes
// a pinned reusable workflow (`owner/shared/.github/workflows/deploy.yml@ref`),
// the `@ref` on the reusable workflow repository itself cannot be modified
// without independent review.
func verifyReusableWorkflowTargetRef(
	id domain.CloudIdentity,
	rule policy.CompiledRule,
	sel policy.TargetSelector,
	wfRepo string,
	wfAtRef string,
	snapshot domain.GitHubSnapshot,
) (domain.Finding, bool) {
	if sel.WorkflowRef == "" {
		return domain.Finding{}, false
	}
	if wfRepo == "" || policy.ContainsWildcard(wfRepo) {
		return buildFinding(id, rule, domain.ClassPaperLock, domain.TierAnyOrgRepo, domain.SeverityHigh,
			domain.DefectUnconstrainedWorkflowCaller, sel.WorkflowRef, sel.WorkflowRef,
			fmt.Sprintf("Cloud policy uses wildcard repository in `job_workflow_ref` (%s), allowing unreviewed reusable workflow repositories.", sel.WorkflowRef),
			"Pin `job_workflow_ref` to an exact repository path and review-protected `@refs/heads/...` or commit SHA.", nil), true
	}
	if wfAtRef == "" || policy.ContainsWildcard(wfAtRef) {
		return buildFinding(id, rule, domain.ClassPaperLock, domain.TierSingleWriter, domain.SeverityHigh,
			domain.DefectUnprotectedBranch, wfRepo, sel.WorkflowRef,
			fmt.Sprintf("Cloud policy `job_workflow_ref` (%s) uses a wildcard `@ref` on %s; any writer on %s can push an unreviewed workflow branch to backdoor execution.", sel.WorkflowRef, wfRepo, wfRepo),
			fmt.Sprintf("Pin `job_workflow_ref` to an exact review-protected branch (`@refs/heads/main`), restricted tag, or 40-char commit SHA on %s.", wfRepo), nil), true
	}
	if isLikelyCommitSHA(wfAtRef) {
		return domain.Finding{}, false
	}

	wfEv, found := snapshot.LookupRepo(wfRepo)
	if !found || wfEv.IsUnverified() {
		reason := fmt.Sprintf("reusable workflow target repository %q governance could not be verified", wfRepo)
		if found && wfEv.Reason != "" {
			reason = wfEv.Reason
		}
		return unverifiedFinding(id, rule, wfRepo, domain.DefectInsufficientGitHubPerms, reason), true
	}
	if wfEv.IsMissing() {
		return buildFinding(id, rule, domain.ClassPaperLock, domain.TierOrphanedTrust, domain.SeverityCritical,
			domain.DefectDeletedMutableTarget, wfRepo, sel.WorkflowRef,
			fmt.Sprintf("Cloud policy `job_workflow_ref` references non-existent repository %q.", wfRepo),
			"Remove orphaned trust rule or update `job_workflow_ref` to an active repository.", nil), true
	}

	wfRepoGov := wfEv.Value
	if strings.HasPrefix(wfAtRef, "refs/tags/") {
		tg := evaluateTagGate(wfRepoGov, wfAtRef)
		if tg.outcome == gateUnverified {
			return unverifiedFinding(id, rule, wfRepo, tg.defect, tg.summary), true
		}
		if tg.outcome == gateBroken {
			return buildFinding(id, rule, domain.ClassPaperLock, tg.tier, tg.severity,
				tg.defect, wfRepo, sel.WorkflowRef,
				fmt.Sprintf("Reusable workflow repository %s does not restrict tag %q: %s", wfRepo, wfAtRef, tg.summary),
				tg.remediation, nil), true
		}
		return domain.Finding{}, false
	}

	bg := evaluateBranchGate(wfRepoGov, wfAtRef)
	if bg.outcome == gateUnverified {
		return unverifiedFinding(id, rule, wfRepo, bg.defect, bg.summary), true
	}
	if bg.outcome == gateBroken {
		return buildFinding(id, rule, domain.ClassPaperLock, bg.tier, bg.severity,
			bg.defect, wfRepo, sel.WorkflowRef,
			fmt.Sprintf("Reusable workflow repository %s does not enforce independent review on %q; a writer on %s can modify the called workflow without approval.", wfRepo, wfAtRef, wfRepo),
			bg.remediation, nil), true
	}
	return domain.Finding{}, false
}

func checkCustomPropertiesGate(
	id domain.CloudIdentity,
	rule policy.CompiledRule,
	sel policy.TargetSelector,
	auds []string,
	concreteWfRef string,
	snapshot domain.GitHubSnapshot,
	orgGov *domain.OrgGovernance,
) (domain.Finding, bool) {
	orgEv, found := snapshot.LookupOrg(sel.Org)
	if !found || orgEv.IsUnverified() {
		reason := fmt.Sprintf("organization custom property schema for %q is unverified", sel.Org)
		if found && orgEv.Reason != "" {
			reason = orgEv.Reason
		}
		return unverifiedFinding(id, rule, sel.Org+"/*", domain.DefectInsufficientGitHubPerms, reason), true
	}
	if orgEv.IsMissing() {
		return buildFinding(id, rule, domain.ClassPaperLock, domain.TierOrphanedTrust, domain.SeverityCritical,
			domain.DefectDeletedMutableTarget, sel.Org+"/*", sel.Org,
			fmt.Sprintf("Cloud trust rule references non-existent GitHub organization %q.", sel.Org),
			"Remove orphaned cloud trust rule immediately.", nil), true
	}

	schemaMap := orgEv.Value.CustomPropertiesSchema
	for propName, propVal := range sel.CustomProperties {
		ev, ok := schemaMap[propName]
		if !ok || ev.IsUnverified() {
			return unverifiedFinding(id, rule, sel.Org+"/*", domain.DefectInsufficientGitHubPerms,
				fmt.Sprintf("custom property %q edit policy on org %q could not be verified", propName, sel.Org)), true
		}
		if ev.IsMissing() {
			return buildFinding(id, rule, domain.ClassPaperLock, domain.TierClaimDrift, domain.SeverityHigh,
				domain.DefectCustomSubTemplateDrift, sel.Org+"/*", "custom_property:"+propName,
				fmt.Sprintf("Cloud policy checks GitHub custom property %q, which is not defined in org %q.", propName, sel.Org),
				"Define the organization custom property with `values_editable_by: org_actors` or remove the stale trust rule.", nil), true
		}
		if ev.Value.ValuesEditableBy == domain.EditableByOrgAndRepoActors {
			canaryTok := githuboidc.SynthesizeToken(githuboidc.TokenParams{
				Owner:            sel.Org,
				OwnerID:          orgEv.Value.ID,
				Repo:             "sandbox-self-promoted",
				RepoID:           77777788,
				Audiences:        auds,
				Ref:              sampleRefOrMain(sel.Ref),
				Environment:      strings.NewReplacer("*", "prod", "?", "1").Replace(sel.Environment),
				JobWorkflowRef:   concreteWfRef,
				CustomProperties: sel.CustomProperties,
				OrgGov:           orgGov,
			})
			if ok, err := rule.Evaluate(canaryTok); err == nil && ok {
				return buildFinding(id, rule, domain.ClassPaperLock, domain.TierAnyOrgRepo, domain.SeverityHigh,
					domain.DefectSelfEditableCustomProp, sel.Org+"/*", fmt.Sprintf("custom_property:%s=%s", propName, propVal),
					fmt.Sprintf("Cloud policy gates access on GitHub OIDC custom property `%s=%s`, but org %q allows repository actors (`org_and_repo_actors`) to set that property on any repo they administer.", propName, propVal, sel.Org),
					fmt.Sprintf("Lock custom property %q in GitHub Organization Settings to `values_editable_by: org_actors` only.", propName),
					makeWitness(domain.TierAnyOrgRepo, canaryTok)), true
			}
		}
	}
	return domain.Finding{}, false
}

func resolveRepoInSnapshot(snapshot domain.GitHubSnapshot, sel policy.TargetSelector) (domain.Evidence[domain.RepoGovernance], bool) {
	if sel.Repo != "" {
		if ev, ok := snapshot.LookupRepo(sel.Repo); ok {
			return ev, true
		}
	}
	if sel.RepoID > 0 {
		for _, ev := range snapshot.Repos {
			if ev.IsVerified() && ev.Value.ID == sel.RepoID {
				return ev, true
			}
		}
		idKey := fmt.Sprintf("repo_id:%d", sel.RepoID)
		if ev, ok := snapshot.LookupRepo(idKey); ok {
			return ev, true
		}
	}
	return domain.Evidence[domain.RepoGovernance]{}, false
}

func lookupVerifiedOrg(snapshot domain.GitHubSnapshot, org string) *domain.OrgGovernance {
	if org == "" {
		return nil
	}
	if ev, ok := snapshot.LookupOrg(org); ok && ev.IsVerified() {
		v := ev.Value
		return &v
	}
	return nil
}

func resolveOwnerID(sel policy.TargetSelector, org *domain.OrgGovernance) int64 {
	if sel.OwnerID > 0 {
		return sel.OwnerID
	}
	if org != nil && org.ID > 0 {
		return org.ID
	}
	return 100001
}

func mergedRepoProps(repo domain.RepoGovernance, selProps map[string]string) map[string]string {
	out := make(map[string]string)
	if repo.CustomProperties.IsVerified() {
		for k, v := range repo.CustomProperties.Value {
			out[k] = v
		}
	}
	for k, v := range selProps {
		if _, exists := out[k]; !exists {
			out[k] = v
		}
	}
	return out
}

func synthesizeIntendedToken(
	sel policy.TargetSelector,
	auds []string,
	concreteWfRef string,
	repoGov domain.RepoGovernance,
	orgGov *domain.OrgGovernance,
	props map[string]string,
	mode githuboidc.SubjectMode,
) domain.ClaimBag {
	ref := sel.Ref
	if ref == "" || ref == "*" || strings.ContainsAny(ref, "*?") {
		if strings.HasPrefix(ref, "refs/tags/") {
			ref = strings.NewReplacer("*", "1.0.0", "?", "1").Replace(ref)
		} else if ref != "" && ref != "*" && strings.HasPrefix(ref, "refs/heads/") {
			ref = strings.NewReplacer("*", "probe", "?", "1").Replace(ref)
		} else {
			ref = "refs/heads/" + defaultBranchOrMain(repoGov)
		}
	}
	evName := "push"
	if sel.AllowsPullRequest && sel.Environment == "" && sel.Ref == "" {
		evName = "pull_request"
		ref = "refs/pull/1/merge"
	}
	return githuboidc.SynthesizeToken(githuboidc.TokenParams{
		Owner:            repoGov.Owner,
		OwnerID:          repoGov.OwnerID,
		Repo:             repoGov.Name,
		RepoID:           repoGov.ID,
		Audiences:        auds,
		Ref:              ref,
		Environment:      strings.NewReplacer("*", "prod", "?", "1").Replace(sel.Environment),
		EventName:        evName,
		WorkflowPath:     extractWorkflowPath(sel.WorkflowRef),
		WorkflowRef:      ref,
		JobWorkflowRef:   concreteWfRef,
		CustomProperties: props,
		Mode:             mode,
		RepoGov:          &repoGov,
		OrgGov:           orgGov,
	})
}

func instantiateWorkflowRef(wfRef string) string {
	if wfRef == "" {
		return ""
	}
	return strings.NewReplacer("*", "deploy", "?", "1").Replace(wfRef)
}

func extractWorkflowPath(wfRef string) string {
	if wfRef == "" {
		return ".github/workflows/ci.yml"
	}
	pathPart := wfRef
	if at := strings.IndexByte(wfRef, '@'); at != -1 {
		pathPart = wfRef[:at]
	}
	segs := strings.SplitN(pathPart, "/", 3)
	if len(segs) == 3 {
		return strings.NewReplacer("*", "deploy", "?", "1").Replace(segs[2])
	}
	return ".github/workflows/ci.yml"
}

func sampleRefOrMain(ref string) string {
	if ref == "" || strings.ContainsAny(ref, "*?") {
		return "refs/heads/main"
	}
	return ref
}

func sampleRefOrUnreviewed(ref string) string {
	if ref == "" || ref == "*" || ref == "refs/*" || ref == "refs/heads/*" {
		return "refs/heads/paperlock-unreviewed-branch"
	}
	if strings.ContainsAny(ref, "*?") {
		return strings.NewReplacer("*", "unreviewed", "?", "1").Replace(ref)
	}
	return ref
}

func formatCustomProps(m map[string]string) string {
	parts := make([]string, 0, len(m))
	for k, v := range m {
		parts = append(parts, fmt.Sprintf("%s=%s", k, v))
	}
	return strings.Join(parts, ",")
}

func severityForBroad(priv domain.PrivilegeTier) domain.Severity {
	switch priv {
	case domain.PrivilegeAdmin:
		return domain.SeverityHigh
	case domain.PrivilegeMutating:
		return domain.SeverityMedium
	default:
		return domain.SeverityLow
	}
}

func severityForOrgWildcard(priv domain.PrivilegeTier) domain.Severity {
	switch priv {
	case domain.PrivilegeAdmin, domain.PrivilegeMutating:
		return domain.SeverityHigh
	default:
		return domain.SeverityMedium
	}
}

func unverifiedFinding(id domain.CloudIdentity, rule policy.CompiledRule, target string, defect domain.DefectCode, reason string) domain.Finding {
	return buildFinding(id, rule, domain.ClassUnverified, domain.TierUnverified, domain.SeverityMedium,
		defect, target, "", reason,
		"Grant minimal read-only visibility (`Administration: read` for branch/ruleset protections) or simplify opaque policy expressions.",
		nil)
}

func buildFinding(
	id domain.CloudIdentity,
	rule policy.CompiledRule,
	cls domain.FindingClass,
	tier domain.ReachabilityTier,
	sev domain.Severity,
	defect domain.DefectCode,
	targetRepo string,
	targetScope string,
	summary string,
	remediation string,
	witness *domain.TokenWitness,
) domain.Finding {
	return domain.Finding{
		IdentityID:     id.ID,
		IdentityName:   id.Name,
		Provider:       id.Provider,
		RuleID:         rule.ID(),
		Class:          cls,
		Tier:           tier,
		Severity:       sev,
		Defect:         defect,
		TargetRepo:     targetRepo,
		TargetScope:    targetScope,
		Summary:        summary,
		Remediation:    remediation,
		SourceLocation: id.SourceLocation,
		Witness:        witness,
	}
}
