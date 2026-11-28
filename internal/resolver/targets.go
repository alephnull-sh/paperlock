package resolver

import (
	"slices"
	"strings"

	"github.com/alephnull-sh/paperlock/internal/domain"
)

// GitHubTargetPlan specifies the minimal set of GitHub orgs, repositories,
// branches, tags, environments, and workflow inspections required to verify a
// set of cloud OIDC identities.
type GitHubTargetPlan struct {
	Orgs              []string
	Repos             []string
	RepoBranches      map[string][]string
	RepoTags          map[string][]string
	RepoEnvironments  map[string][]string
	RepoNeedsWorkflow map[string]bool
}

// NewGitHubTargetPlan initializes an empty GitHubTargetPlan.
func NewGitHubTargetPlan() GitHubTargetPlan {
	return GitHubTargetPlan{
		RepoBranches:      make(map[string][]string),
		RepoTags:          make(map[string][]string),
		RepoEnvironments:  make(map[string][]string),
		RepoNeedsWorkflow: make(map[string]bool),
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

func (p *GitHubTargetPlan) addUniqueMapItem(dst map[string][]string, repoKey, val string) {
	if repoKey == "" || val == "" {
		return
	}
	if !slices.Contains(dst[repoKey], val) {
		dst[repoKey] = append(dst[repoKey], val)
	}
}

// ExtractTargetPlan compiles cloud identities and derives the exact GitHub
// organizations, repositories, branches, tags, and environments they reference.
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
				repoKey := plan.AddRepo(sel.Repo)
				if repoKey == "" {
					continue
				}
				if sel.Environment != "" && !strings.ContainsAny(sel.Environment, "*?") {
					plan.addUniqueMapItem(plan.RepoEnvironments, repoKey, sel.Environment)
				}
				if strings.HasPrefix(sel.Ref, "refs/heads/") {
					br := strings.TrimPrefix(sel.Ref, "refs/heads/")
					if !strings.ContainsAny(br, "*?") {
						plan.addUniqueMapItem(plan.RepoBranches, repoKey, br)
					}
				} else if strings.HasPrefix(sel.Ref, "refs/tags/") {
					tg := strings.TrimPrefix(sel.Ref, "refs/tags/")
					plan.addUniqueMapItem(plan.RepoTags, repoKey, tg)
				}
				if sel.WorkflowRef != "" {
					plan.RepoNeedsWorkflow[repoKey] = true
				}
			}
		}
	}
	slices.Sort(plan.Orgs)
	slices.Sort(plan.Repos)
	return plan
}
