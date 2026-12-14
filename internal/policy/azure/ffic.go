package azurepolicy

import (
	"fmt"
	"strconv"
	"strings"
	"unicode"

	"github.com/alephnull-sh/paperlock/internal/domain"
	"github.com/alephnull-sh/paperlock/internal/policy"
)

const (
	maxFFICBytes   = 8192
	maxFFICDepth   = 64
	maxDNFBranches = 64
)

type fficNode interface {
	eval(bag domain.ClaimBag) bool
}

type fficLogicalOp int

const (
	fficAnd fficLogicalOp = iota
	fficOr
)

type fficBinary struct {
	op          fficLogicalOp
	left, right fficNode
}

func (b *fficBinary) eval(bag domain.ClaimBag) bool {
	if b.op == fficAnd {
		return b.left.eval(bag) && b.right.eval(bag)
	}
	return b.left.eval(bag) || b.right.eval(bag)
}

type fficMatchOp int

const (
	fficEq fficMatchOp = iota
	fficMatches
)

type fficPredicate struct {
	claimKey string
	op       fficMatchOp
	literal  string
}

func (p *fficPredicate) eval(bag domain.ClaimBag) bool {
	vals, ok := bag.Values(p.claimKey)
	if !ok || len(vals) == 0 {
		return false
	}
	for _, v := range vals {
		switch p.op {
		case fficEq:
			if v == p.literal {
				return true
			}
		case fficMatches:
			if policy.MatchGlob(p.literal, v, false) {
				return true
			}
		}
	}
	return false
}

type tokenKind int

const (
	tokEOF tokenKind = iota
	tokLParen
	tokRParen
	tokLBracket
	tokRBracket
	tokIdent
	tokString
)

type token struct {
	kind tokenKind
	val  string
	pos  int
}

func lexFFIC(src string) ([]token, error) {
	if len(src) > maxFFICBytes {
		return nil, &policy.UnsupportedExpressionError{
			Dialect: "entra-ffic",
			Reason:  fmt.Sprintf("expression exceeds %d bytes", maxFFICBytes),
		}
	}

	var out []token
	i := 0
	for i < len(src) {
		ch := src[i]
		if ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n' {
			i++
			continue
		}
		switch ch {
		case '(':
			out = append(out, token{kind: tokLParen, val: "(", pos: i})
			i++
		case ')':
			out = append(out, token{kind: tokRParen, val: ")", pos: i})
			i++
		case '[':
			out = append(out, token{kind: tokLBracket, val: "[", pos: i})
			i++
		case ']':
			out = append(out, token{kind: tokRBracket, val: "]", pos: i})
			i++
		case '\'', '"':
			quote := ch
			start := i
			i++
			var sb strings.Builder
			closed := false
			for i < len(src) {
				c := src[i]
				if c == '\\' && i+1 < len(src) {
					sb.WriteByte(src[i+1])
					i += 2
					continue
				}
				if c == quote {
					if i+1 < len(src) && src[i+1] == quote {
						sb.WriteByte(quote)
						i += 2
						continue
					}
					i++
					closed = true
					break
				}
				sb.WriteByte(c)
				i++
			}
			if !closed {
				return nil, &policy.UnsupportedExpressionError{
					Dialect: "entra-ffic",
					Reason:  fmt.Sprintf("unterminated string literal at offset %d", start),
				}
			}
			out = append(out, token{kind: tokString, val: sb.String(), pos: start})
		default:
			if unicode.IsLetter(rune(ch)) || unicode.IsDigit(rune(ch)) || ch == '_' || ch == '-' {
				start := i
				for i < len(src) {
					r := rune(src[i])
					if unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_' || r == '-' {
						i++
					} else {
						break
					}
				}
				out = append(out, token{kind: tokIdent, val: src[start:i], pos: start})
			} else {
				return nil, &policy.UnsupportedExpressionError{
					Dialect: "entra-ffic",
					Reason:  fmt.Sprintf("unexpected character %q at offset %d", ch, i),
				}
			}
		}
	}
	out = append(out, token{kind: tokEOF, pos: len(src)})
	return out, nil
}

type fficParser struct {
	tokens []token
	idx    int
}

func parseFFICExpression(src string) (fficNode, error) {
	if strings.TrimSpace(src) == "" {
		return nil, &policy.UnsupportedExpressionError{
			Dialect: "entra-ffic",
			Reason:  "empty claimsMatchingExpression",
		}
	}
	toks, err := lexFFIC(src)
	if err != nil {
		return nil, err
	}
	p := &fficParser{tokens: toks}
	node, err := p.parseOr(0)
	if err != nil {
		return nil, err
	}
	if p.peek().kind != tokEOF {
		return nil, &policy.UnsupportedExpressionError{
			Dialect: "entra-ffic",
			Reason:  fmt.Sprintf("unexpected trailing token %q at offset %d", p.peek().val, p.peek().pos),
		}
	}
	return node, nil
}

func (p *fficParser) peek() token {
	return p.tokens[p.idx]
}

func (p *fficParser) next() token {
	t := p.tokens[p.idx]
	if p.idx+1 < len(p.tokens) {
		p.idx++
	}
	return t
}

func (p *fficParser) parseOr(depth int) (fficNode, error) {
	if depth > maxFFICDepth {
		return nil, &policy.UnsupportedExpressionError{
			Dialect: "entra-ffic",
			Reason:  "expression nesting exceeds safety limit",
		}
	}
	left, err := p.parseAnd(depth + 1)
	if err != nil {
		return nil, err
	}
	for p.peek().kind == tokIdent && strings.EqualFold(p.peek().val, "or") {
		p.next()
		right, err := p.parseAnd(depth + 1)
		if err != nil {
			return nil, err
		}
		left = &fficBinary{op: fficOr, left: left, right: right}
	}
	return left, nil
}

func (p *fficParser) parseAnd(depth int) (fficNode, error) {
	left, err := p.parsePrimary(depth + 1)
	if err != nil {
		return nil, err
	}
	for p.peek().kind == tokIdent && strings.EqualFold(p.peek().val, "and") {
		p.next()
		right, err := p.parsePrimary(depth + 1)
		if err != nil {
			return nil, err
		}
		left = &fficBinary{op: fficAnd, left: left, right: right}
	}
	return left, nil
}

func (p *fficParser) parsePrimary(depth int) (fficNode, error) {
	if depth > maxFFICDepth {
		return nil, &policy.UnsupportedExpressionError{
			Dialect: "entra-ffic",
			Reason:  "expression nesting exceeds safety limit",
		}
	}
	if p.peek().kind == tokLParen {
		p.next()
		inner, err := p.parseOr(depth + 1)
		if err != nil {
			return nil, err
		}
		if p.peek().kind != tokRParen {
			return nil, &policy.UnsupportedExpressionError{
				Dialect: "entra-ffic",
				Reason:  fmt.Sprintf("expected ')' at offset %d", p.peek().pos),
			}
		}
		p.next()
		return inner, nil
	}
	return p.parsePredicate()
}

func (p *fficParser) parsePredicate() (fficNode, error) {
	head := p.next()
	if head.kind != tokIdent || head.val != "claims" {
		return nil, &policy.UnsupportedExpressionError{
			Dialect: "entra-ffic",
			Reason:  fmt.Sprintf("expected 'claims[...]' at offset %d, got %q", head.pos, head.val),
		}
	}
	if p.next().kind != tokLBracket {
		return nil, &policy.UnsupportedExpressionError{
			Dialect: "entra-ffic",
			Reason:  "expected '[' after claims",
		}
	}
	claimTok := p.next()
	if claimTok.kind != tokString || claimTok.val == "" {
		return nil, &policy.UnsupportedExpressionError{
			Dialect: "entra-ffic",
			Reason:  "expected non-empty claim name string inside claims[...]",
		}
	}
	if p.next().kind != tokRBracket {
		return nil, &policy.UnsupportedExpressionError{
			Dialect: "entra-ffic",
			Reason:  "expected ']' after claim name",
		}
	}

	opTok := p.next()
	if opTok.kind != tokIdent {
		return nil, &policy.UnsupportedExpressionError{
			Dialect: "entra-ffic",
			Reason:  fmt.Sprintf("expected operator ('eq' or 'matches') at offset %d", opTok.pos),
		}
	}
	var op fficMatchOp
	switch strings.ToLower(opTok.val) {
	case "eq":
		op = fficEq
	case "matches":
		op = fficMatches
	default:
		return nil, &policy.UnsupportedExpressionError{
			Dialect: "entra-ffic",
			Reason:  fmt.Sprintf("unsupported Entra FFIC operator %q", opTok.val),
		}
	}

	valTok := p.next()
	if valTok.kind != tokString && valTok.kind != tokIdent {
		return nil, &policy.UnsupportedExpressionError{
			Dialect: "entra-ffic",
			Reason:  fmt.Sprintf("expected literal value after %q at offset %d", opTok.val, valTok.pos),
		}
	}

	return &fficPredicate{
		claimKey: claimTok.val,
		op:       op,
		literal:  valTok.val,
	}, nil
}

// extractFFICSelectors expands a parsed FFIC AST into bounded conjunctive
// clauses and extracts a TargetSelector per disjunctive branch. Returns an
// UnsupportedExpressionError if expansion exceeds maxDNFBranches rather than
// silently truncating clauses.
func extractFFICSelectors(root fficNode) ([]policy.TargetSelector, string, error) {
	clauses, err := expandDNF(root)
	if err != nil {
		return nil, "", err
	}
	out := make([]policy.TargetSelector, 0, len(clauses))
	var opaqueReasons []string
	for _, preds := range clauses {
		sel, opaque := predsToSelector(preds)
		out = append(out, sel)
		if opaque != "" {
			opaqueReasons = append(opaqueReasons, opaque)
		}
	}
	return out, strings.Join(opaqueReasons, "; "), nil
}

func expandDNF(n fficNode) ([][]*fficPredicate, error) {
	switch v := n.(type) {
	case *fficPredicate:
		return [][]*fficPredicate{{v}}, nil
	case *fficBinary:
		left, err := expandDNF(v.left)
		if err != nil {
			return nil, err
		}
		right, err := expandDNF(v.right)
		if err != nil {
			return nil, err
		}
		if v.op == fficOr {
			if len(left)+len(right) > maxDNFBranches {
				return nil, &policy.UnsupportedExpressionError{
					Dialect: "entra-ffic",
					Reason:  fmt.Sprintf("claimsMatchingExpression exceeds %d disjunctive branches", maxDNFBranches),
				}
			}
			return append(left, right...), nil
		}
		var prod [][]*fficPredicate
		for _, l := range left {
			for _, r := range right {
				if len(prod) >= maxDNFBranches {
					return nil, &policy.UnsupportedExpressionError{
						Dialect: "entra-ffic",
						Reason:  fmt.Sprintf("claimsMatchingExpression exceeds %d conjunctive DNF branches", maxDNFBranches),
					}
				}
				merged := make([]*fficPredicate, 0, len(l)+len(r))
				merged = append(merged, l...)
				merged = append(merged, r...)
				prod = append(prod, merged)
			}
		}
		return prod, nil
	default:
		return nil, nil
	}
}

func predsToSelector(preds []*fficPredicate) (policy.TargetSelector, string) {
	var sel policy.TargetSelector
	hasSub := false
	subCount := 0
	var opaque []string

	for _, pr := range preds {
		isWild := pr.op == fficMatches
		switch pr.claimKey {
		case "sub":
			hasSub = true
			subCount++
			if isWild && strings.HasPrefix(strings.TrimSpace(pr.literal), "*") && strings.TrimSpace(pr.literal) != "*" {
				opaque = append(opaque, fmt.Sprintf("leading-wildcard sub pattern %q", pr.literal))
			}
			parsed := policy.ParseGitHubSubjectPattern(pr.literal, isWild)
			mergeSelector(&sel, parsed)
		case "repository":
			if isWild && policy.ContainsWildcard(pr.literal) {
				parsed := policy.ParseGitHubSubjectPattern("repo:"+pr.literal+":*", true)
				mergeSelector(&sel, parsed)
			} else {
				sel.Repo = pr.literal
				if parts := strings.SplitN(pr.literal, "/", 2); len(parts) == 2 {
					sel.Org = parts[0]
				}
				sel.IsOrgWildcard = false
			}
		case "repository_owner":
			if isWild && policy.ContainsWildcard(pr.literal) {
				if pr.literal == "*" {
					sel.IsOpenSubject = true
				} else {
					sel.Org = strings.TrimRight(pr.literal, "*?")
					sel.IsUnanchoredOrgPrefix = true
				}
			} else {
				sel.Org = pr.literal
			}
		case "repository_id":
			if id, err := strconv.ParseInt(pr.literal, 10, 64); err == nil {
				sel.RepoID = id
				sel.HasImmutableIDPin = true
			} else {
				opaque = append(opaque, fmt.Sprintf("non-numeric repository_id %q", pr.literal))
			}
		case "repository_owner_id":
			if id, err := strconv.ParseInt(pr.literal, 10, 64); err == nil {
				sel.OwnerID = id
			} else {
				opaque = append(opaque, fmt.Sprintf("non-numeric repository_owner_id %q", pr.literal))
			}
		case "environment":
			sel.Environment = pr.literal
			if isWild && policy.ContainsWildcard(pr.literal) {
				sel.IsEnvWildcard = true
			} else {
				sel.IsBranchWildcard = false
			}
		case "ref":
			sel.Ref = pr.literal
			if isWild && (pr.literal == "*" || pr.literal == "refs/*" || pr.literal == "refs/heads/*") {
				sel.IsBranchWildcard = true
			} else if !policy.ContainsWildcard(pr.literal) {
				sel.IsBranchWildcard = false
			}
		case "job_workflow_ref", "workflow_ref":
			// Keep caller Repo/Ref unbound when only job_workflow_ref is constrained.
			sel.WorkflowRef = pr.literal
		case "event_name":
			if pr.literal == "pull_request" {
				sel.AllowsPullRequest = true
			}
		case "ref_protected":
			if strings.EqualFold(pr.literal, "true") {
				sel.IsBranchWildcard = false
			}
		case "aud", "iss":
		case "runner_environment", "actor", "ref_type", "repository_visibility":
			opaque = append(opaque, fmt.Sprintf("auxiliary claim %q", pr.claimKey))
		default:
			if sel.CustomProperties == nil {
				sel.CustomProperties = make(map[string]string)
			}
			propName := strings.TrimPrefix(pr.claimKey, "custom_property:")
			sel.CustomProperties[propName] = pr.literal
		}
	}

	if subCount > 1 {
		opaque = append(opaque, "multiple conjunctive sub predicates")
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

func mergeSelector(dst *policy.TargetSelector, src policy.TargetSelector) {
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
