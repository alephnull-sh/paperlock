package gcppolicy

import (
	"fmt"
	"strconv"
	"strings"

	"cel.dev/cel-go/cel"
	celast "cel.dev/cel-go/common/ast"
	"cel.dev/cel-go/common/operators"
	"github.com/alephnull-sh/paperlock/internal/policy"
)

const maxCELDNFBranches = 64

type claimConstraint struct {
	claim    string
	op       string // "eq", "glob"
	val      string
	wildcard bool
}

// attributeTemplate represents a linear string expression over assertion claims:
// `delims[0] + claims[0] + delims[1] + claims[1] + ... + delims[n]`.
// Direct pass-through `assertion.sub` has claims=["sub"], delims=["", ""].
// Composite `assertion.repository_id + ':' + assertion.environment` has
// claims=["repository_id", "environment"], delims=["", ":", ""].
type attributeTemplate struct {
	claims []string
	delims []string
}

type templateSegment struct {
	isLit bool
	val   string
}

func resolveAttributeTemplate(ast *cel.Ast) (attributeTemplate, bool) {
	if ast == nil {
		return attributeTemplate{}, false
	}
	var segs []templateSegment
	if !flattenConcatSegments(ast.NativeRep().Expr(), &segs) || len(segs) == 0 {
		return attributeTemplate{}, false
	}

	// Coalesce adjacent literals and reject adjacent claims with no separator!
	var tmpl attributeTemplate
	curLit := ""
	prevWasClaim := false
	for _, s := range segs {
		if s.isLit {
			curLit += s.val
			prevWasClaim = false
			continue
		}
		if prevWasClaim && curLit == "" {
			// Two claims concatenated with no delimiter (`assertion.a + assertion.b`) cannot be uniquely split.
			return attributeTemplate{}, false
		}
		tmpl.delims = append(tmpl.delims, curLit)
		tmpl.claims = append(tmpl.claims, s.val)
		curLit = ""
		prevWasClaim = true
	}
	tmpl.delims = append(tmpl.delims, curLit)
	if len(tmpl.claims) == 0 {
		return attributeTemplate{}, false
	}
	return tmpl, true
}

func flattenConcatSegments(e celast.Expr, dst *[]templateSegment) bool {
	if e == nil {
		return false
	}
	if lit, ok := extractStringLiteral(e); ok {
		*dst = append(*dst, templateSegment{isLit: true, val: lit})
		return true
	}
	if claim, ok := extractClaimIdent(e, nil); ok {
		*dst = append(*dst, templateSegment{isLit: false, val: claim})
		return true
	}
	if e.Kind() == celast.CallKind {
		call := e.AsCall()
		if call.FunctionName() == operators.Add && len(call.Args()) == 2 {
			return flattenConcatSegments(call.Args()[0], dst) && flattenConcatSegments(call.Args()[1], dst)
		}
	}
	return false
}

// matchTemplateValue decomposes a bound attribute value (e.g. "1475197463:live-lab")
// against an attributeTemplate (e.g. assertion.repository_id + ':' + assertion.environment).
func matchTemplateValue(tmpl attributeTemplate, raw string) ([]claimConstraint, bool) {
	if len(tmpl.claims) == 0 || len(tmpl.delims) != len(tmpl.claims)+1 {
		return nil, false
	}
	if !strings.HasPrefix(raw, tmpl.delims[0]) || !strings.HasSuffix(raw, tmpl.delims[len(tmpl.delims)-1]) {
		return nil, false
	}
	rem := raw[len(tmpl.delims[0]) : len(raw)-len(tmpl.delims[len(tmpl.delims)-1])]
	out := make([]claimConstraint, 0, len(tmpl.claims))

	for i, claim := range tmpl.claims {
		if i == len(tmpl.claims)-1 {
			out = append(out, claimConstraint{claim: claim, op: "eq", val: rem})
			return out, true
		}
		delim := tmpl.delims[i+1]
		idx := strings.Index(rem, delim)
		if idx == -1 {
			return nil, false
		}
		val := rem[:idx]
		out = append(out, claimConstraint{claim: claim, op: "eq", val: val})
		rem = rem[idx+len(delim):]
	}
	return out, true
}

// extractConditionDNF expands a compiled CEL `attributeCondition` AST into DNF
// conjunctive clauses across `&&`, `||`, and `in [...]`, recording any opaque
// CEL constructs that cannot be statically inverted.
func extractConditionDNF(
	ast *cel.Ast,
	attrToClaim map[string]string,
	attrTemplates map[string]attributeTemplate,
) ([][]claimConstraint, string, error) {
	if ast == nil {
		return nil, "", nil
	}
	var opaque []string
	clauses, err := celExprToDNF(ast.NativeRep().Expr(), attrToClaim, attrTemplates, &opaque)
	if err != nil {
		return nil, "", err
	}
	return clauses, strings.Join(opaque, "; "), nil
}

func celExprToDNF(
	e celast.Expr,
	attrToClaim map[string]string,
	attrTemplates map[string]attributeTemplate,
	opaque *[]string,
) ([][]claimConstraint, error) {
	if e == nil {
		return [][]claimConstraint{{}}, nil
	}
	if e.Kind() == celast.LiteralKind {
		if b, ok := e.AsLiteral().Value().(bool); ok && b {
			return [][]claimConstraint{{}}, nil
		}
		*opaque = append(*opaque, "constant false/literal CEL condition")
		return [][]claimConstraint{{}}, nil
	}
	if e.Kind() != celast.CallKind {
		*opaque = append(*opaque, "non-call CEL condition expression")
		return [][]claimConstraint{{}}, nil
	}

	call := e.AsCall()
	fn := call.FunctionName()
	args := call.Args()

	switch fn {
	case operators.LogicalAnd:
		if len(args) != 2 {
			*opaque = append(*opaque, "malformed CEL &&")
			return [][]claimConstraint{{}}, nil
		}
		left, err := celExprToDNF(args[0], attrToClaim, attrTemplates, opaque)
		if err != nil {
			return nil, err
		}
		right, err := celExprToDNF(args[1], attrToClaim, attrTemplates, opaque)
		if err != nil {
			return nil, err
		}
		var prod [][]claimConstraint
		for _, l := range left {
			for _, r := range right {
				if len(prod) >= maxCELDNFBranches {
					return nil, &policy.UnsupportedExpressionError{
						Dialect: "gcp-wif-cel",
						Reason:  fmt.Sprintf("attributeCondition exceeds %d conjunctive DNF branches", maxCELDNFBranches),
					}
				}
				merged := make([]claimConstraint, 0, len(l)+len(r))
				merged = append(merged, l...)
				merged = append(merged, r...)
				prod = append(prod, merged)
			}
		}
		return prod, nil

	case operators.LogicalOr:
		if len(args) != 2 {
			*opaque = append(*opaque, "malformed CEL ||")
			return [][]claimConstraint{{}}, nil
		}
		left, err := celExprToDNF(args[0], attrToClaim, attrTemplates, opaque)
		if err != nil {
			return nil, err
		}
		right, err := celExprToDNF(args[1], attrToClaim, attrTemplates, opaque)
		if err != nil {
			return nil, err
		}
		if len(left)+len(right) > maxCELDNFBranches {
			return nil, &policy.UnsupportedExpressionError{
				Dialect: "gcp-wif-cel",
				Reason:  fmt.Sprintf("attributeCondition exceeds %d disjunctive DNF branches", maxCELDNFBranches),
			}
		}
		return append(left, right...), nil

	case operators.Equals:
		if len(args) == 2 {
			if cs, ok := matchEqualityConstraint(args[0], args[1], attrToClaim, attrTemplates); ok {
				return [][]claimConstraint{cs}, nil
			}
			if cs, ok := matchEqualityConstraint(args[1], args[0], attrToClaim, attrTemplates); ok {
				return [][]claimConstraint{cs}, nil
			}
		}
		*opaque = append(*opaque, "unrecognized CEL == operand")
		return [][]claimConstraint{{}}, nil

	case operators.In:
		if len(args) == 2 && args[1].Kind() == celast.ListKind {
			elems := args[1].AsList().Elements()
			if len(elems) == 0 {
				*opaque = append(*opaque, "empty CEL 'in []' list")
				return [][]claimConstraint{{}}, nil
			}
			var branches [][]claimConstraint
			allMatched := true
			for _, elem := range elems {
				if cs, ok := matchEqualityConstraint(args[0], elem, attrToClaim, attrTemplates); ok {
					branches = append(branches, cs)
					if len(branches) > maxCELDNFBranches {
						return nil, &policy.UnsupportedExpressionError{
							Dialect: "gcp-wif-cel",
							Reason:  fmt.Sprintf("attributeCondition 'in' list exceeds %d elements", maxCELDNFBranches),
						}
					}
				} else {
					allMatched = false
				}
			}
			if allMatched && len(branches) > 0 {
				return branches, nil
			}
		}
		*opaque = append(*opaque, "unrecognized CEL 'in' expression")
		return [][]claimConstraint{{}}, nil

	case "startsWith":
		target := call.Target()
		if target != nil && len(args) == 1 {
			if claim, ok := extractClaimIdent(target, attrToClaim); ok {
				if prefix, ok := extractStringLiteral(args[0]); ok {
					return [][]claimConstraint{{{
						claim:    claim,
						op:       "glob",
						val:      prefix + "*",
						wildcard: true,
					}}}, nil
				}
			}
		}
		*opaque = append(*opaque, "unrecognized CEL startsWith() receiver")
		return [][]claimConstraint{{}}, nil

	case "matches":
		target := call.Target()
		if target != nil && len(args) == 1 {
			if claim, ok := extractClaimIdent(target, attrToClaim); ok {
				if pat, ok := extractStringLiteral(args[0]); ok {
					glob, exact := regexToGlobIfSimple(pat)
					if exact {
						return [][]claimConstraint{{{
							claim:    claim,
							op:       "glob",
							val:      glob,
							wildcard: policy.ContainsWildcard(glob),
						}}}, nil
					}
					*opaque = append(*opaque, fmt.Sprintf("complex CEL regex matches(%q)", pat))
					return [][]claimConstraint{{}}, nil
				}
			}
		}
		*opaque = append(*opaque, "unrecognized CEL matches() expression")
		return [][]claimConstraint{{}}, nil

	default:
		*opaque = append(*opaque, fmt.Sprintf("CEL operator/function %q", fn))
		return [][]claimConstraint{{}}, nil
	}
}

func matchEqualityConstraint(
	lhs, rhs celast.Expr,
	attrToClaim map[string]string,
	attrTemplates map[string]attributeTemplate,
) ([]claimConstraint, bool) {
	lit, ok := extractStringLiteral(rhs)
	if !ok {
		return nil, false
	}
	if claim, ok := extractClaimIdent(lhs, attrToClaim); ok {
		return []claimConstraint{{claim: claim, op: "eq", val: lit}}, true
	}
	if attrKey, ok := extractAttrKey(lhs); ok && attrTemplates != nil {
		if tmpl, exists := attrTemplates[attrKey]; exists {
			return matchTemplateValue(tmpl, lit)
		}
	}
	return nil, false
}

func extractAttrKey(e celast.Expr) (string, bool) {
	if e == nil {
		return "", false
	}
	if e.Kind() == celast.SelectKind {
		sel := e.AsSelect()
		if op := sel.Operand(); op != nil && op.Kind() == celast.IdentKind {
			switch op.AsIdent() {
			case "attribute":
				return "attribute." + sel.FieldName(), true
			case "google":
				return "google." + sel.FieldName(), true
			}
		}
	}
	if e.Kind() == celast.CallKind {
		call := e.AsCall()
		if call.FunctionName() == operators.Index && len(call.Args()) == 2 {
			base := call.Args()[0]
			if key, ok := extractStringLiteral(call.Args()[1]); ok && base.Kind() == celast.IdentKind {
				switch base.AsIdent() {
				case "attribute":
					return "attribute." + key, true
				case "google":
					return "google." + key, true
				}
			}
		}
	}
	return "", false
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

// regexToGlobIfSimple converts anchored/simple RE2 patterns (e.g. `^repo:acme/app:.*$`)
// into an exact glob, returning ok=false if the regex uses character classes,
// alternations, quantifiers, or escapes that cannot be safely approximated.
func regexToGlobIfSimple(re string) (string, bool) {
	if re == "" {
		return "", false
	}
	hasLeadingAnchor := strings.HasPrefix(re, "^")
	hasTrailingAnchor := strings.HasSuffix(re, "$")
	body := strings.TrimSuffix(strings.TrimPrefix(re, "^"), "$")

	var sb strings.Builder
	if !hasLeadingAnchor {
		sb.WriteByte('*')
	}
	for i := 0; i < len(body); i++ {
		ch := body[i]
		if ch == '.' && i+1 < len(body) && body[i+1] == '*' {
			sb.WriteByte('*')
			i++
			continue
		}
		if ch == '\\' && i+1 < len(body) {
			next := body[i+1]
			switch next {
			case '.', '-', '/', ':', '@', '_':
				sb.WriteByte(next)
				i++
				continue
			default:
				return "", false
			}
		}
		switch ch {
		case '[', ']', '(', ')', '|', '+', '?', '{', '}', '^', '$', '.':
			return "", false
		default:
			sb.WriteByte(ch)
		}
	}
	if !hasTrailingAnchor {
		sb.WriteByte('*')
	}
	return sb.String(), true
}

func constraintsToSelector(cs []claimConstraint) (policy.TargetSelector, string) {
	var sel policy.TargetSelector
	hasSub := false
	var opaque []string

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
				if sel.Repo != "" && !strings.EqualFold(sel.Repo, c.val) {
					opaque = append(opaque, fmt.Sprintf("conflicting repository constraints (%q vs %q)", sel.Repo, c.val))
				}
				sel.Repo = c.val
				if parts := strings.SplitN(c.val, "/", 2); len(parts) == 2 {
					sel.Org = parts[0]
				}
				sel.IsOrgWildcard = false
			}
		case "repository_owner":
			if c.wildcard && policy.ContainsWildcard(c.val) {
				if c.val == "*" {
					sel.IsOpenSubject = true
				} else {
					sel.Org = strings.TrimRight(c.val, "*?")
					sel.IsUnanchoredOrgPrefix = true
				}
			} else {
				if sel.Org != "" && !strings.EqualFold(sel.Org, c.val) {
					opaque = append(opaque, fmt.Sprintf("conflicting repository_owner constraints (%q vs %q)", sel.Org, c.val))
				}
				sel.Org = c.val
			}
		case "repository_id":
			if id, err := strconv.ParseInt(c.val, 10, 64); err == nil {
				if sel.RepoID > 0 && sel.RepoID != id {
					opaque = append(opaque, "conflicting repository_id constraints")
				}
				sel.RepoID = id
				sel.HasImmutableIDPin = true
			} else {
				opaque = append(opaque, fmt.Sprintf("non-numeric repository_id %q", c.val))
			}
		case "repository_owner_id":
			if id, err := strconv.ParseInt(c.val, 10, 64); err == nil {
				sel.OwnerID = id
			} else {
				opaque = append(opaque, fmt.Sprintf("non-numeric repository_owner_id %q", c.val))
			}
		case "environment":
			if sel.Environment != "" && sel.Environment != c.val {
				opaque = append(opaque, "conflicting environment constraints")
			}
			sel.Environment = c.val
			if c.wildcard && policy.ContainsWildcard(c.val) {
				sel.IsEnvWildcard = true
			} else {
				sel.IsBranchWildcard = false
			}
		case "ref":
			if sel.Ref != "" && sel.Ref != "*" && sel.Ref != c.val {
				opaque = append(opaque, "conflicting ref constraints")
			}
			sel.Ref = c.val
			if c.wildcard && (c.val == "*" || c.val == "refs/*" || c.val == "refs/heads/*") {
				sel.IsBranchWildcard = true
			} else if !c.wildcard {
				sel.IsBranchWildcard = false
			}
		case "job_workflow_ref", "workflow_ref":
			// Keep caller Repo and Ref independent from the called reusable workflow.
			sel.WorkflowRef = c.val
		case "event_name":
			if c.val == "pull_request" {
				sel.AllowsPullRequest = true
			}
		case "ref_protected":
			if strings.EqualFold(c.val, "true") {
				sel.IsBranchWildcard = false
			}
		case "aud", "iss":
		case "runner_environment", "actor", "ref_type", "repository_visibility":
			opaque = append(opaque, fmt.Sprintf("auxiliary claim %q", c.claim))
		default:
			if sel.CustomProperties == nil {
				sel.CustomProperties = make(map[string]string)
			}
			propName := strings.TrimPrefix(c.claim, "custom_property:")
			sel.CustomProperties[propName] = c.val
		}
	}

	if sel.Org != "" || sel.OwnerID > 0 || sel.Repo != "" || sel.RepoID > 0 || sel.RepoPattern != "" {
		sel.IsOpenSubject = false
	}

	if !hasSub {
		if sel.Org == "" && sel.OwnerID == 0 && sel.Repo == "" && sel.RepoID == 0 && sel.RepoPattern == "" {
			if sel.WorkflowRef == "" {
				sel.IsOpenSubject = true
			}
		} else if sel.Repo == "" && sel.RepoID == 0 && sel.RepoPattern == "" && !sel.IsUnanchoredOrgPrefix {
			sel.IsOrgWildcard = true
		}
		if sel.Environment == "" && sel.Ref == "" && len(sel.CustomProperties) == 0 {
			sel.IsBranchWildcard = true
		}
	}
	return sel, strings.Join(opaque, "; ")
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
		dst.IsOrgWildcard = false
	}
	if src.RepoPattern != "" && dst.Repo == "" {
		dst.RepoPattern = src.RepoPattern
	}
	if src.RepoID > 0 {
		dst.RepoID = src.RepoID
	}
	if src.Environment != "" {
		dst.Environment = src.Environment
		if !src.IsEnvWildcard {
			dst.IsBranchWildcard = false
		}
	}
	if src.Ref != "" {
		if dst.Ref == "" || dst.Ref == "*" {
			dst.Ref = src.Ref
		}
		if !policy.ContainsWildcard(src.Ref) {
			dst.IsBranchWildcard = false
		}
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
	if dst.Repo == "" {
		dst.IsUnanchoredOrgPrefix = dst.IsUnanchoredOrgPrefix || src.IsUnanchoredOrgPrefix
		dst.IsOrgWildcard = dst.IsOrgWildcard || src.IsOrgWildcard
		dst.IsUnanchoredRepoPrefix = dst.IsUnanchoredRepoPrefix || src.IsUnanchoredRepoPrefix
	}
	if dst.Environment == "" && (dst.Ref == "" || policy.ContainsWildcard(dst.Ref)) {
		dst.IsBranchWildcard = dst.IsBranchWildcard || src.IsBranchWildcard
	}
	dst.IsEnvWildcard = dst.IsEnvWildcard || src.IsEnvWildcard
	for k, v := range src.CustomProperties {
		if dst.CustomProperties == nil {
			dst.CustomProperties = make(map[string]string)
		}
		dst.CustomProperties[k] = v
	}
}
