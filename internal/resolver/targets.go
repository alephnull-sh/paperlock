package resolver

import (
	"slices"
	"strings"

	"github.com/alephnull-sh/paperlock/internal/domain"
	"github.com/alephnull-sh/paperlock/internal/policy"
)

// GitHubTargetPlan specifies the minimal set of GitHub orgs, repositories,
// repository IDs, branches, tags, environments, and workflow inspections
// required to verify a set of cloud OIDC identities.
type GitHubTargetPlan struct {
	Orgs               []string
	Repos              []string
	RepoIDs            []int64
	RepoBranches       map[string][]string
	RepoTags           map[string][]string
	RepoEnvironments   map[string][]string
	RepoNeedsWorkflow  map[string]bool
	RepoIDBranches     map[int64][]string
	RepoIDTags         map[int64][]string
	RepoIDEnvironments map[int64][]string
}

// NewGitHubTargetPlan initializes an empty GitHubTargetPlan.
func NewGitHubTargetPlan() GitHubTargetPlan {
	return GitHubTargetPlan{
		RepoBranches:       make(map[string][]string),
		RepoTags:           make(map[string][]string),
		RepoEnvironments:   make(map[string][]string),
		RepoNeedsWorkflow:  make(map[string]bool),
		RepoIDBranches:     make(map[int64][]string),
		RepoIDTags:         make(map[int64][]string),
		RepoIDEnvironments: make(map[int64][]string),
	}
}

func (p *GitHubTargetPlan) AddOrg(org string) {
	org = strings.TrimSpace(org)
	if org == "" || strings.ContainsAny(org, "*?") {
		return
	}
	for _, existing := range p.Orgs {
		if strings.EqualFold(existing, org) {
			return
		}
	}
	p.Orgs = append(p.Orgs, org)
}

func (p *GitHubTargetPlan) AddRepo(fullRepo string) string {
	fullRepo = strings.TrimSpace(fullRepo)
	if fullRepo == "" || strings.ContainsAny(fullRepo, "*?") || !strings.Contains(fullRepo, "/") {
		return ""
	}
	parts := strings.SplitN(fullRepo, "/", 2)
	p.AddOrg(parts[0])
	key := strings.ToLower(fullRepo)
	for _, existing := range p.Repos {
		if strings.ToLower(existing) == key {
			return strings.ToLower(existing)
		}
	}
	p.Repos = append(p.Repos, fullRepo)
	return key
}

func (p *GitHubTargetPlan) AddRepoID(id int64) {
	if id <= 0 {
		return
	}
	if !slices.Contains(p.RepoIDs, id) {
		p.RepoIDs = append(p.RepoIDs, id)
	}
}

func (p *GitHubTargetPlan) addUniqueMapItem(dst map[string][]string, repoKey, val string) {
	if repoKey == "" || val == "" {
		return
	}
	if !slices.Contains(dst[repoKey], val) {
		dst[repoKey] = append(dst[repoKey], val)
	}
}

func (p *GitHubTargetPlan) addUniqueIDMapItem(dst map[int64][]string, repoID int64, val string) {
	if repoID <= 0 || val == "" {
		return
	}
	if !slices.Contains(dst[repoID], val) {
		dst[repoID] = append(dst[repoID], val)
	}
}

// ExtractTargetPlan compiles cloud identities and derives the exact GitHub
// organizations, repositories (by name and by numeric repository_id), reusable
// workflow target repositories, branches, tags, and environments they reference.
func ExtractTargetPlan(identities []domain.CloudIdentity) GitHubTargetPlan {
	plan := NewGitHubTargetPlan()
	for _, id := range identities {
		rules, err := CompileIdentity(id)
		if err != nil {
			continue
		}
		for _, r := range rules {
			if r.Disabled() {
				continue
			}
			for _, sel := range r.Hints().Selectors {
				if sel.Org != "" {
					plan.AddOrg(sel.Org)
				}

				// Also discover the called reusable workflow's repository and @ref!
				if sel.WorkflowRef != "" {
					wOrg, wRepo, wRef := policy.ExtractRepoFromWorkflowRef(sel.WorkflowRef)
					if wOrg != "" {
						plan.AddOrg(wOrg)
					}
					if wfRepoKey := plan.AddRepo(wRepo); wfRepoKey != "" {
						plan.RepoNeedsWorkflow[wfRepoKey] = true
						recordRefOnRepo(&plan, wfRepoKey, wRef)
					}
				}

				repoKey := plan.AddRepo(sel.Repo)
				if repoKey != "" {
					if sel.Environment != "" && !strings.ContainsAny(sel.Environment, "*?") {
						plan.addUniqueMapItem(plan.RepoEnvironments, repoKey, sel.Environment)
					}
					recordRefOnRepo(&plan, repoKey, sel.Ref)
					if sel.WorkflowRef != "" {
						plan.RepoNeedsWorkflow[repoKey] = true
					}
					continue
				}

				if sel.RepoID > 0 {
					plan.AddRepoID(sel.RepoID)
					if sel.Environment != "" && !strings.ContainsAny(sel.Environment, "*?") {
						plan.addUniqueIDMapItem(plan.RepoIDEnvironments, sel.RepoID, sel.Environment)
					}
					recordRefOnRepoID(&plan, sel.RepoID, sel.Ref)
				}
			}
		}
	}
	slices.Sort(plan.Orgs)
	slices.Sort(plan.Repos)
	slices.Sort(plan.RepoIDs)
	return plan
}

func recordRefOnRepo(plan *GitHubTargetPlan, repoKey, ref string) {
	if strings.HasPrefix(ref, "refs/heads/") {
		br := strings.TrimPrefix(ref, "refs/heads/")
		if !strings.ContainsAny(br, "*?") {
			plan.addUniqueMapItem(plan.RepoBranches, repoKey, br)
		} else if br != "*" {
			// Probe concrete instantiation of prefix/pattern branch (e.g. `release/*` -> `release/probe`)
			// so classic wildcard branch protection on GitHub is accurately queried.
			probe := strings.NewReplacer("*", "probe", "?", "1").Replace(br)
			plan.addUniqueMapItem(plan.RepoBranches, repoKey, probe)
		}
	} else if strings.HasPrefix(ref, "refs/tags/") {
		tg := strings.TrimPrefix(ref, "refs/tags/")
		plan.addUniqueMapItem(plan.RepoTags, repoKey, tg)
	} else if ref != "" && !strings.HasPrefix(ref, "refs/") && !isLikelyCommitSHA(ref) && !strings.ContainsAny(ref, "*?") {
		// Short branch/tag ref after `@` in job_workflow_ref (e.g. `@main`)
		plan.addUniqueMapItem(plan.RepoBranches, repoKey, ref)
	}
}

func recordRefOnRepoID(plan *GitHubTargetPlan, repoID int64, ref string) {
	if strings.HasPrefix(ref, "refs/heads/") {
		br := strings.TrimPrefix(ref, "refs/heads/")
		if !strings.ContainsAny(br, "*?") {
			plan.addUniqueIDMapItem(plan.RepoIDBranches, repoID, br)
		} else if br != "*" {
			probe := strings.NewReplacer("*", "probe", "?", "1").Replace(br)
			plan.addUniqueIDMapItem(plan.RepoIDBranches, repoID, probe)
		}
	} else if strings.HasPrefix(ref, "refs/tags/") {
		tg := strings.TrimPrefix(ref, "refs/tags/")
		plan.addUniqueIDMapItem(plan.RepoIDTags, repoID, tg)
	}
}

func isLikelyCommitSHA(s string) bool {
	if len(s) != 40 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}
