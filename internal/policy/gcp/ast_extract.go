package gcppolicy

import (
	"strconv"
	"strings"

	"cel.dev/cel-go/cel"
	celast "cel.dev/cel-go/common/ast"
	"cel.dev/cel-go/common/operators"
	"github.com/alephnull-sh/paperlock/internal/policy"
)

type claimConstraint struct {
	claim    string
	op       string // "eq", "prefix", "glob"
	val      string
	wildcard bool
}

// resolveAttributeSource inspects a CEL AST for an `attributeMapping` entry
// such as `assertion.repository` or `assertion['sub']` and returns the direct
// assertion claim name if it is a direct pass-through.
func resolveAttributeSource(ast *cel.Ast) (string, bool) {
	if ast == nil {
		return "", false
	}
	return extractClaimIdent(ast.NativeRep().Expr(), nil)
}

// extractConditionConstraints walks a compiled CEL `attributeCondition` AST and
// collects conjunctive constraints on `assertion.*` or mapped `attribute.*`.
func extractConditionConstraints(ast *cel.Ast, attrToClaim map[string]string) []claimConstraint {
	if ast == nil {
		return nil
	}
	var out []claimConstraint
	walkCELExpr(ast.NativeRep().Expr(), attrToClaim, &out)
	return out
}

func walkCELExpr(e celast.Expr, attrToClaim map[string]string, out *[]claimConstraint) {
	if e == nil {
		return
	}
	if e.Kind() != celast.CallKind {
		return
	}
	call := e.AsCall()
	fn := call.FunctionName()
	args := call.Args()

	switch fn {
	case operators.LogicalAnd:
		for _, a := range args {
			walkCELExpr(a, attrToClaim, out)
		}
	case operators.LogicalOr:
		// Collect literals from both branches so candidate repos/orgs are still discovered;
		// exact authorization is always verified by executing cel.Program.Eval!
		for _, a := range args {
			walkCELExpr(a, attrToClaim, out)
		}
	case operators.Equals:
		if len(args) == 2 {
			if claim, lit, ok := matchClaimAndString(args[0], args[1], attrToClaim); ok {
				*out = append(*out, claimConstraint{claim: claim, op: "eq", val: lit})
			} else if claim, lit, ok := matchClaimAndString(args[1], args[0], attrToClaim); ok {
				*out = append(*out, claimConstraint{claim: claim, op: "eq", val: lit})
			}
		}
	case operators.In:
		if len(args) == 2 {
			if claim, ok := extractClaimIdent(args[0], attrToClaim); ok && args[1].Kind() == celast.ListKind {
				for _, elem := range args[1].AsList().Elements() {
					if s, ok := extractStringLiteral(elem); ok {
						*out = append(*out, claimConstraint{claim: claim, op: "eq", val: s})
					}
				}
			}
		}
	case "startsWith":
		target := call.Target()
		if target != nil && len(args) == 1 {
			if claim, ok := extractClaimIdent(target, attrToClaim); ok {
				if prefix, ok := extractStringLiteral(args[0]); ok {
					*out = append(*out, claimConstraint{
						claim:    claim,
						op:       "glob",
						val:      prefix + "*",
						wildcard: true,
					})
				}
			}
		}
	case "matches":
		target := call.Target()
		if target != nil && len(args) == 1 {
			if claim, ok := extractClaimIdent(target, attrToClaim); ok {
				if pat, ok := extractStringLiteral(args[0]); ok {
					*out = append(*out, claimConstraint{
						claim:    claim,
						op:       "regex",
						val:      regexToApproximateGlob(pat),
						wildcard: true,
					})
				}
			}
		}
	}
}

func matchClaimAndString(lhs, rhs celast.Expr, attrToClaim map[string]string) (string, string, bool) {
	claim, ok := extractClaimIdent(lhs, attrToClaim)
	if !ok {
		return "", "", false
	}
	lit, ok := extractStringLiteral(rhs)
	if !ok {
		return "", "", false
	}
	return claim, lit, true
}

func extractClaimIdent(e celast.Expr, attrToClaim map[string]string) (string, bool) {
	if e == nil {
		return "", false
	}
	switch e.Kind() {
	case celast.SelectKind:
		sel := e.AsSelect()
		op := sel.Operand()
		if op != nil && op.Kind() == celast.IdentKind {
			switch op.AsIdent() {
			case "assertion":
				return sel.FieldName(), true
			case "attribute":
				if attrToClaim != nil {
					if mapped, ok := attrToClaim["attribute."+sel.FieldName()]; ok {
						return mapped, true
					}
				}
			case "google":
				if sel.FieldName() == "subject" && attrToClaim != nil {
					if mapped, ok := attrToClaim["google.subject"]; ok {
						return mapped, true
					}
				}
			}
		}
		// Nested custom property: `assertion.custom_properties.tier`
		if op != nil && op.Kind() == celast.SelectKind {
			parent := op.AsSelect()
			if parent.Operand() != nil && parent.Operand().Kind() == celast.IdentKind &&
				parent.Operand().AsIdent() == "assertion" && parent.FieldName() == "custom_properties" {
				return "custom_property:" + sel.FieldName(), true
			}
		}
	case celast.CallKind:
		call := e.AsCall()
		if call.FunctionName() == operators.Index && len(call.Args()) == 2 {
			base := call.Args()[0]
			idx := call.Args()[1]
			key, ok := extractStringLiteral(idx)
			if !ok {
				return "", false
			}
			if base.Kind() == celast.IdentKind {
				switch base.AsIdent() {
				case "assertion":
					return key, true
				case "attribute":
					if attrToClaim != nil {
						if mapped, ok := attrToClaim["attribute."+key]; ok {
							return mapped, true
						}
					}
				}
			}
		}
	}
	return "", false
}

func extractStringLiteral(e celast.Expr) (string, bool) {
	if e == nil || e.Kind() != celast.LiteralKind {
		return "", false
	}
	s, ok := e.AsLiteral().Value().(string)
	return s, ok
}

func regexToApproximateGlob(re string) string {
	s := strings.TrimPrefix(re, "^")
	s = strings.TrimSuffix(s, "$")
	s = strings.ReplaceAll(s, ".*", "*")
	s = strings.ReplaceAll(s, ".+", "*")
	return s
}

func constraintsToSelector(cs []claimConstraint) policy.TargetSelector {
	var sel policy.TargetSelector
	hasSub := false

	for _, c := range cs {
		switch c.claim {
		case "sub":
			hasSub = true
			parsed := policy.ParseGitHubSubjectPattern(c.val, c.wildcard)
			mergeGCPSelector(&sel, parsed)
		case "repository":
			if c.wildcard && policy.ContainsWildcard(c.val) {
				parsed := policy.ParseGitHubSubjectPattern("repo:"+c.val+":*", true)
				mergeGCPSelector(&sel, parsed)
			} else if !c.wildcard {
				sel.Repo = c.val
				if parts := strings.SplitN(c.val, "/", 2); len(parts) == 2 {
					sel.Org = parts[0]
				}
			}
		case "repository_owner":
			if c.wildcard && policy.ContainsWildcard(c.val) {
				sel.Org = strings.TrimRight(c.val, "*?")
				sel.IsUnanchoredOrgPrefix = true
			} else {
				sel.Org = c.val
			}
		case "repository_id":
			if id, err := strconv.ParseInt(c.val, 10, 64); err == nil {
				sel.RepoID = id
				sel.HasImmutableIDPin = true
			}
		case "repository_owner_id":
			if id, err := strconv.ParseInt(c.val, 10, 64); err == nil {
				sel.OwnerID = id
			}
		case "environment":
			sel.Environment = c.val
			if !c.wildcard {
				sel.IsBranchWildcard = false
			}
		case "ref":
			sel.Ref = c.val
			if c.wildcard && (c.val == "*" || c.val == "refs/*" || c.val == "refs/heads/*") {
				sel.IsBranchWildcard = true
			} else if !c.wildcard {
				sel.IsBranchWildcard = false
			}
		case "job_workflow_ref", "workflow_ref":
			sel.WorkflowRef = c.val
			wOrg, wRepo, wRef := policy.ExtractRepoFromWorkflowRef(c.val)
			if sel.Org == "" && wOrg != "" {
				sel.Org = wOrg
			}
			if sel.Repo == "" && wRepo != "" && !policy.ContainsWildcard(wRepo) {
				sel.Repo = wRepo
			}
			if sel.Ref == "" && wRef != "" {
				sel.Ref = wRef
			}
		case "event_name":
			if c.val == "pull_request" {
				sel.AllowsPullRequest = true
			}
		case "ref_protected":
			if strings.EqualFold(c.val, "true") {
				sel.IsBranchWildcard = false
			}
		case "aud", "iss", "runner_environment", "actor", "ref_type", "repository_visibility":
		default:
			if sel.CustomProperties == nil {
				sel.CustomProperties = make(map[string]string)
			}
			propName := strings.TrimPrefix(c.claim, "custom_property:")
			sel.CustomProperties[propName] = c.val
		}
	}

	if !hasSub {
		if sel.Org == "" && sel.OwnerID == 0 && sel.Repo == "" && sel.RepoID == 0 && sel.RepoPattern == "" && sel.WorkflowRef == "" {
			sel.IsOpenSubject = true
		} else if sel.Repo == "" && sel.RepoID == 0 && sel.RepoPattern == "" && sel.WorkflowRef == "" {
			sel.IsOrgWildcard = true
		}
		if sel.Environment == "" && sel.Ref == "" && sel.WorkflowRef == "" && len(sel.CustomProperties) == 0 {
			sel.IsBranchWildcard = true
		}
	}
	return sel
}

func mergeGCPSelector(dst *policy.TargetSelector, src policy.TargetSelector) {
	if src.Org != "" {
		dst.Org = src.Org
	}
	if src.OwnerID > 0 {
		dst.OwnerID = src.OwnerID
	}
	if src.Repo != "" {
		dst.Repo = src.Repo
	}
	if src.RepoPattern != "" {
		dst.RepoPattern = src.RepoPattern
	}
	if src.RepoID > 0 {
		dst.RepoID = src.RepoID
	}
	if src.Environment != "" {
		dst.Environment = src.Environment
	}
	if src.Ref != "" {
		dst.Ref = src.Ref
	}
	if src.WorkflowRef != "" {
		dst.WorkflowRef = src.WorkflowRef
	}
	if src.AllowsPullRequest {
		dst.AllowsPullRequest = true
	}
	if src.ExpectsImmutableSub != nil {
		dst.ExpectsImmutableSub = src.ExpectsImmutableSub
	}
	if src.HasImmutableIDPin {
		dst.HasImmutableIDPin = true
	}
	dst.IsOpenSubject = dst.IsOpenSubject || src.IsOpenSubject
	dst.IsUnanchoredOrgPrefix = dst.IsUnanchoredOrgPrefix || src.IsUnanchoredOrgPrefix
	dst.IsOrgWildcard = dst.IsOrgWildcard || src.IsOrgWildcard
	dst.IsUnanchoredRepoPrefix = dst.IsUnanchoredRepoPrefix || src.IsUnanchoredRepoPrefix
	dst.IsBranchWildcard = dst.IsBranchWildcard || src.IsBranchWildcard
	for k, v := range src.CustomProperties {
		if dst.CustomProperties == nil {
			dst.CustomProperties = make(map[string]string)
		}
		dst.CustomProperties[k] = v
	}
}
