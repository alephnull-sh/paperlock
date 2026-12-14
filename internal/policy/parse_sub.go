package policy

import (
	"strconv"
	"strings"
)

// ParseGitHubSubjectPattern extracts a structured TargetSelector from a GitHub
// OIDC `sub` value or glob pattern (`repo:owner/name:...`, immutable
// `repo:owner@oid/name@rid:...`, or custom `key:value:...` subjects).
func ParseGitHubSubjectPattern(pattern string, wildcardOperator bool) TargetSelector {
	var sel TargetSelector
	trimmed := strings.TrimSpace(pattern)
	if trimmed == "" || (wildcardOperator && trimmed == "*") {
		sel.IsOpenSubject = true
		return sel
	}

	if !strings.HasPrefix(trimmed, "repo:") {
		parseCustomKeyValueSubject(trimmed, wildcardOperator, &sel)
		return sel
	}

	rest := strings.TrimPrefix(trimmed, "repo:")
	colonIdx := strings.IndexByte(rest, ':')

	var repoExpr, contextExpr string
	if colonIdx == -1 {
		repoExpr = rest
	} else {
		repoExpr = rest[:colonIdx]
		contextExpr = rest[colonIdx+1:]
	}

	parseRepoSegment(repoExpr, colonIdx != -1, wildcardOperator, &sel)
	if contextExpr != "" {
		parseContextSegment(contextExpr, wildcardOperator, &sel)
	} else if wildcardOperator && strings.HasSuffix(repoExpr, "*") {
		// e.g. `repo:acme/*` or `repo:acme/app*` with no `:` separator at all:
		// matches any context (branches, tags, PRs, environments).
		sel.IsBranchWildcard = true
	}
	return sel
}

func parseRepoSegment(repoExpr string, hasTrailingColon bool, wildcardOperator bool, sel *TargetSelector) {
	slashIdx := strings.IndexByte(repoExpr, '/')
	if slashIdx == -1 {
		if wildcardOperator && repoExpr == "*" {
			sel.IsOpenSubject = true
			return
		}
		if wildcardOperator && ContainsWildcard(repoExpr) {
			sel.Org = strings.TrimRight(repoExpr, "*?")
			sel.RepoPattern = repoExpr
			sel.IsUnanchoredOrgPrefix = true
			return
		}
		sel.Org = repoExpr
		return
	}

	ownerPart := repoExpr[:slashIdx]
	namePart := repoExpr[slashIdx+1:]

	owner, ownerID, ownerHasAt := splitImmutableEntity(ownerPart)
	name, repoID, nameHasAt := splitImmutableEntity(namePart)

	if ownerHasAt || nameHasAt {
		t := true
		sel.ExpectsImmutableSub = &t
		if ownerID > 0 && repoID > 0 {
			sel.HasImmutableIDPin = true
		}
	} else if !wildcardOperator || (!ContainsWildcard(ownerPart) && !ContainsWildcard(namePart)) {
		f := false
		sel.ExpectsImmutableSub = &f
	}

	sel.OwnerID = ownerID
	sel.RepoID = repoID

	if wildcardOperator && ContainsWildcard(owner) {
		if owner == "*" {
			sel.IsOpenSubject = true
		} else {
			sel.Org = strings.TrimRight(owner, "*?")
			sel.IsUnanchoredOrgPrefix = true
		}
		sel.RepoPattern = repoExpr
		return
	}

	sel.Org = owner
	if wildcardOperator && ContainsWildcard(name) {
		sel.RepoPattern = owner + "/" + name
		if name == "*" {
			sel.IsOrgWildcard = true
		} else if !hasTrailingColon && strings.HasSuffix(name, "*") {
			sel.IsUnanchoredRepoPrefix = true
		} else {
			sel.IsUnanchoredRepoPrefix = true
		}
		return
	}

	if name != "" {
		sel.Repo = owner + "/" + name
	}
}

func splitImmutableEntity(part string) (name string, id int64, hasAt bool) {
	atIdx := strings.IndexByte(part, '@')
	if atIdx == -1 {
		return part, 0, false
	}
	name = part[:atIdx]
	idStr := part[atIdx+1:]
	if parsed, err := strconv.ParseInt(idStr, 10, 64); err == nil {
		id = parsed
	}
	return name, id, true
}

func parseContextSegment(ctx string, wildcardOperator bool, sel *TargetSelector) {
	if wildcardOperator && ctx == "*" {
		sel.Ref = "*"
		sel.IsBranchWildcard = true
		sel.AllowsPullRequest = true
		return
	}
	switch {
	case strings.HasPrefix(ctx, "environment:"):
		env := strings.TrimPrefix(ctx, "environment:")
		if idx := strings.IndexByte(env, ':'); idx != -1 {
			env = env[:idx]
		}
		sel.Environment = env
		if wildcardOperator && ContainsWildcard(env) {
			sel.IsEnvWildcard = true
		}
	case ctx == "pull_request" || strings.HasPrefix(ctx, "pull_request:"):
		sel.AllowsPullRequest = true
	case strings.HasPrefix(ctx, "ref:"):
		ref := strings.TrimPrefix(ctx, "ref:")
		if idx := strings.IndexByte(ref, ':'); idx != -1 {
			ref = ref[:idx]
		}
		sel.Ref = ref
		if wildcardOperator && isBroadBranchGlob(ref) {
			sel.IsBranchWildcard = true
		}
	case strings.HasPrefix(ctx, "job_workflow_ref:"):
		sel.WorkflowRef = strings.TrimPrefix(ctx, "job_workflow_ref:")
	default:
		if wildcardOperator && ContainsWildcard(ctx) {
			sel.IsBranchWildcard = true
		}
	}
}

func isBroadBranchGlob(ref string) bool {
	switch ref {
	case "*", "refs/*", "refs/heads/*":
		return true
	}
	return false
}

func parseCustomKeyValueSubject(subj string, wildcardOperator bool, sel *TargetSelector) {
	parts := strings.Split(subj, ":")
	for i := 0; i+1 < len(parts); i += 2 {
		k, v := parts[i], parts[i+1]
		switch k {
		case "repository_owner":
			if wildcardOperator && ContainsWildcard(v) {
				if v == "*" {
					sel.IsOpenSubject = true
				} else {
					sel.Org = strings.TrimRight(v, "*?")
					sel.IsUnanchoredOrgPrefix = true
				}
			} else {
				sel.Org = v
			}
		case "repository_owner_id":
			if id, err := strconv.ParseInt(v, 10, 64); err == nil {
				sel.OwnerID = id
			}
		case "repository":
			if strings.Contains(v, "/") {
				if wildcardOperator && ContainsWildcard(v) {
					sub := ParseGitHubSubjectPattern("repo:"+v+":*", true)
					sel.Org = sub.Org
					sel.RepoPattern = sub.RepoPattern
					sel.IsOpenSubject = sel.IsOpenSubject || sub.IsOpenSubject
					sel.IsOrgWildcard = sel.IsOrgWildcard || sub.IsOrgWildcard
					sel.IsUnanchoredOrgPrefix = sel.IsUnanchoredOrgPrefix || sub.IsUnanchoredOrgPrefix
					sel.IsUnanchoredRepoPrefix = sel.IsUnanchoredRepoPrefix || sub.IsUnanchoredRepoPrefix
				} else {
					sel.Repo = v
					sel.Org = strings.SplitN(v, "/", 2)[0]
				}
			}
		case "repository_id":
			if id, err := strconv.ParseInt(v, 10, 64); err == nil {
				sel.RepoID = id
				sel.HasImmutableIDPin = true
			}
		case "environment":
			sel.Environment = v
			if wildcardOperator && ContainsWildcard(v) {
				sel.IsEnvWildcard = true
			}
		case "ref":
			sel.Ref = v
			if wildcardOperator && isBroadBranchGlob(v) {
				sel.IsBranchWildcard = true
			}
		case "job_workflow_ref":
			sel.WorkflowRef = v
		default:
			if k == "*" || (wildcardOperator && ContainsWildcard(k)) {
				continue
			}
			if sel.CustomProperties == nil {
				sel.CustomProperties = make(map[string]string)
			}
			sel.CustomProperties[k] = v
		}
	}
	if sel.Org == "" && sel.OwnerID == 0 && sel.Repo == "" && sel.RepoID == 0 && sel.RepoPattern == "" && sel.WorkflowRef == "" {
		sel.IsOpenSubject = true
	}
}

// ExtractRepoFromWorkflowRef parses `owner/repo/.github/workflows/file.yml@ref`
// into ("owner", "owner/repo", "ref").
func ExtractRepoFromWorkflowRef(wfRef string) (org, repo, ref string) {
	atPart := ""
	pathPart := wfRef
	if atIdx := strings.IndexByte(wfRef, '@'); atIdx != -1 {
		pathPart = wfRef[:atIdx]
		atPart = wfRef[atIdx+1:]
	}
	segs := strings.Split(pathPart, "/")
	if len(segs) >= 2 && segs[0] != "" && segs[1] != "" {
		org = segs[0]
		repo = segs[0] + "/" + segs[1]
	}
	return org, repo, atPart
}
