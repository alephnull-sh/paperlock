package awspolicy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/alephnull-sh/paperlock/internal/domain"
	"github.com/alephnull-sh/paperlock/internal/policy"
)

const MaxPolicyBytes = 256 * 1024

// Compile parses an AWS IAM Role trust specification into zero or more
// CompiledRules (one per GitHub OIDC Allow statement, each bound to all
// applicable Deny statements in the same policy document).
func Compile(spec *domain.AWSRoleTrust) ([]policy.CompiledRule, error) {
	if spec == nil || len(spec.AssumeRolePolicyDocument) == 0 {
		return nil, nil
	}
	if len(spec.AssumeRolePolicyDocument) > MaxPolicyBytes {
		return nil, fmt.Errorf("aws assume role policy exceeds %d bytes", MaxPolicyBytes)
	}

	docBytes, err := unwrapPolicyDocument(spec.AssumeRolePolicyDocument)
	if err != nil {
		return nil, err
	}

	var rawDoc rawPolicyDoc
	if err := json.Unmarshal(docBytes, &rawDoc); err != nil {
		return nil, fmt.Errorf("parse aws assume role policy json: %w", err)
	}

	var allowStmts []compiledStatement
	var denyStmts []compiledStatement

	for idx, st := range rawDoc.Statement {
		if !matchesWebIdentityAction(st) {
			continue
		}
		isGitHubFed, fedIssuers := matchesGitHubFederatedPrincipal(st.Principal)
		effect := strings.ToLower(strings.TrimSpace(st.Effect))
		switch effect {
		case "allow":
			if !isGitHubFed {
				continue
			}
			cs, err := compileStatement(idx, st, fedIssuers)
			if err != nil {
				// Preserve unverified error inside rule so Evaluate surfaces it cleanly.
				allowStmts = append(allowStmts, compiledStatement{
					id:         statementID(idx, st.Sid),
					compileErr: err,
				})
				continue
			}
			allowStmts = append(allowStmts, cs)
		case "deny":
			// A Deny on sts:AssumeRoleWithWebIdentity applies whether Principal is "*" or Federated.
			if !isGitHubFed && !principalMatchesAll(st.Principal) {
				continue
			}
			cs, err := compileStatement(idx, st, fedIssuers)
			if err != nil {
				denyStmts = append(denyStmts, compiledStatement{
					id:         statementID(idx, st.Sid),
					compileErr: err,
				})
				continue
			}
			denyStmts = append(denyStmts, cs)
		}
	}

	rules := make([]policy.CompiledRule, 0, len(allowStmts))
	for _, allow := range allowStmts {
		r := &awsRule{
			roleARN: spec.RoleARN,
			allow:   allow,
			denies:  denyStmts,
			hints:   buildHints(allow, denyStmts),
		}
		rules = append(rules, r)
	}
	return rules, nil
}

func unwrapPolicyDocument(raw json.RawMessage) ([]byte, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, fmt.Errorf("empty policy document")
	}
	if trimmed[0] == '"' {
		var s string
		if err := json.Unmarshal(trimmed, &s); err != nil {
			return nil, fmt.Errorf("unquote policy string: %w", err)
		}
		s = strings.TrimSpace(s)
		if strings.HasPrefix(s, "%7B") || strings.HasPrefix(s, "%7b") {
			decoded, err := url.QueryUnescape(s)
			if err != nil {
				return nil, fmt.Errorf("url-decode assume role policy: %w", err)
			}
			return []byte(decoded), nil
		}
		return []byte(s), nil
	}
	return trimmed, nil
}

type rawPolicyDoc struct {
	Version   string        `json:"Version"`
	Statement statementList `json:"Statement"`
}

type statementList []rawStatement

func (l *statementList) UnmarshalJSON(b []byte) error {
	trimmed := bytes.TrimSpace(b)
	if len(trimmed) == 0 {
		return nil
	}
	if trimmed[0] == '[' {
		var arr []rawStatement
		if err := json.Unmarshal(trimmed, &arr); err != nil {
			return err
		}
		*l = arr
		return nil
	}
	var single rawStatement
	if err := json.Unmarshal(trimmed, &single); err != nil {
		return err
	}
	*l = []rawStatement{single}
	return nil
}

type stringOrSlice []string

func (s *stringOrSlice) UnmarshalJSON(b []byte) error {
	trimmed := bytes.TrimSpace(b)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	if trimmed[0] == '[' {
		var arr []any
		if err := json.Unmarshal(trimmed, &arr); err != nil {
			return err
		}
		out := make([]string, 0, len(arr))
		for _, v := range arr {
			out = append(out, scalarJSONToString(v))
		}
		*s = out
		return nil
	}
	var single any
	if err := json.Unmarshal(trimmed, &single); err != nil {
		return err
	}
	*s = []string{scalarJSONToString(single)}
	return nil
}

func scalarJSONToString(v any) string {
	switch val := v.(type) {
	case string:
		return val
	case bool:
		return strconv.FormatBool(val)
	case float64:
		if val == float64(int64(val)) {
			return strconv.FormatInt(int64(val), 10)
		}
		return fmt.Sprint(val)
	default:
		return fmt.Sprint(val)
	}
}

type rawStatement struct {
	Sid       string                              `json:"Sid"`
	Effect    string                              `json:"Effect"`
	Principal json.RawMessage                     `json:"Principal"`
	Action    stringOrSlice                       `json:"Action"`
	NotAction stringOrSlice                       `json:"NotAction"`
	Condition map[string]map[string]stringOrSlice `json:"Condition"`
}

func matchesWebIdentityAction(st rawStatement) bool {
	const target = "sts:assumerolewithwebidentity"
	if len(st.Action) > 0 {
		for _, act := range st.Action {
			if policy.MatchGlob(strings.ToLower(act), target, true) {
				return true
			}
		}
		return false
	}
	if len(st.NotAction) > 0 {
		for _, act := range st.NotAction {
			if policy.MatchGlob(strings.ToLower(act), target, true) {
				return false
			}
		}
		return true
	}
	return false
}

func principalMatchesAll(raw json.RawMessage) bool {
	trimmed := bytes.TrimSpace(raw)
	return bytes.Equal(trimmed, []byte(`"*"`))
}

func matchesGitHubFederatedPrincipal(raw json.RawMessage) (bool, []string) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return false, nil
	}
	if bytes.Equal(trimmed, []byte(`"*"`)) {
		return true, []string{"*"}
	}
	var obj map[string]stringOrSlice
	if err := json.Unmarshal(trimmed, &obj); err != nil {
		return false, nil
	}
	fed, ok := obj["Federated"]
	if !ok {
		return false, nil
	}
	var matched []string
	for _, f := range fed {
		lower := strings.ToLower(f)
		if f == "*" || strings.Contains(lower, "token.actions.githubusercontent.com") {
			matched = append(matched, domain.GitHubActionsIssuer)
		} else {
			matched = append(matched, f)
		}
	}
	for _, m := range matched {
		if m == domain.GitHubActionsIssuer {
			return true, matched
		}
	}
	return false, matched
}

type setModifier int

const (
	modDefault setModifier = iota
	modForAnyValue
	modForAllValues
)

type baseOp int

const (
	opStringEquals baseOp = iota
	opStringNotEquals
	opStringEqualsIgnoreCase
	opStringNotEqualsIgnoreCase
	opStringLike
	opStringNotLike
	opNull
)

type compiledCondition struct {
	rawOperator string
	mod         setModifier
	ifExists    bool
	op          baseOp
	rawKey      string
	claimKey    string
	isOIDCKey   bool
	values      []string
}

type compiledStatement struct {
	id         string
	issuers    []string
	conditions []compiledCondition
	compileErr error
}

func statementID(idx int, sid string) string {
	if strings.TrimSpace(sid) != "" {
		return strings.TrimSpace(sid)
	}
	return fmt.Sprintf("stmt-%d", idx)
}

func compileStatement(idx int, st rawStatement, issuers []string) (compiledStatement, error) {
	cs := compiledStatement{
		id:      statementID(idx, st.Sid),
		issuers: issuers,
	}
	// Deterministic key ordering
	opNames := make([]string, 0, len(st.Condition))
	for opName := range st.Condition {
		opNames = append(opNames, opName)
	}
	slices.Sort(opNames)

	for _, opName := range opNames {
		mod, base, ifExists, err := parseIAMOperator(opName)
		if err != nil {
			return cs, err
		}
		kvMap := st.Condition[opName]
		keys := make([]string, 0, len(kvMap))
		for k := range kvMap {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		for _, k := range keys {
			claimKey, isOIDC := normalizeOIDCClaimKey(k)
			if !isOIDC {
				return cs, &policy.UnsupportedExpressionError{
					Dialect: "aws-iam",
					Reason:  fmt.Sprintf("non-OIDC condition key %q cannot be proven offline", k),
				}
			}
			cs.conditions = append(cs.conditions, compiledCondition{
				rawOperator: opName,
				mod:         mod,
				ifExists:    ifExists,
				op:          base,
				rawKey:      k,
				claimKey:    claimKey,
				isOIDCKey:   true,
				values:      slices.Clone(kvMap[k]),
			})
		}
	}
	return cs, nil
}

func parseIAMOperator(raw string) (setModifier, baseOp, bool, error) {
	s := strings.TrimSpace(raw)
	mod := modDefault
	if strings.HasPrefix(s, "ForAnyValue:") {
		mod = modForAnyValue
		s = strings.TrimPrefix(s, "ForAnyValue:")
	} else if strings.HasPrefix(s, "ForAllValues:") {
		mod = modForAllValues
		s = strings.TrimPrefix(s, "ForAllValues:")
	}

	ifExists := false
	if strings.HasSuffix(s, "IfExists") && s != "Null" {
		ifExists = true
		s = strings.TrimSuffix(s, "IfExists")
	}

	switch s {
	case "StringEquals":
		return mod, opStringEquals, ifExists, nil
	case "StringNotEquals":
		return mod, opStringNotEquals, ifExists, nil
	case "StringEqualsIgnoreCase":
		return mod, opStringEqualsIgnoreCase, ifExists, nil
	case "StringNotEqualsIgnoreCase":
		return mod, opStringNotEqualsIgnoreCase, ifExists, nil
	case "StringLike":
		return mod, opStringLike, ifExists, nil
	case "StringNotLike":
		return mod, opStringNotLike, ifExists, nil
	case "Null":
		return mod, opNull, false, nil
	default:
		return mod, 0, false, &policy.UnsupportedExpressionError{
			Dialect: "aws-iam",
			Reason:  fmt.Sprintf("unsupported IAM condition operator %q", raw),
		}
	}
}

func normalizeOIDCClaimKey(k string) (string, bool) {
	trimmed := strings.TrimSpace(k)
	for _, prefix := range []string{
		"https://token.actions.githubusercontent.com:",
		"token.actions.githubusercontent.com:",
	} {
		if len(trimmed) > len(prefix) && strings.EqualFold(trimmed[:len(prefix)], prefix) {
			return trimmed[len(prefix):], true
		}
	}
	return "", false
}

type awsRule struct {
	roleARN string
	allow   compiledStatement
	denies  []compiledStatement
	hints   policy.ScopeHints
}

func (r *awsRule) ID() string          { return r.allow.id }
func (r *awsRule) Description() string { return fmt.Sprintf("AWS IAM Trust Statement %s", r.allow.id) }
func (r *awsRule) Disabled() bool      { return false }
func (r *awsRule) Hints() policy.ScopeHints {
	return r.hints
}

func (r *awsRule) Evaluate(bag domain.ClaimBag) (bool, error) {
	if r.allow.compileErr != nil {
		return false, r.allow.compileErr
	}
	if !strings.EqualFold(bag.Issuer, domain.GitHubActionsIssuer) {
		return false, nil
	}
	// Explicit Deny overrides Allow. If a Deny statement has an unsupported
	// condition, fail closed into `unverified` rather than ignoring the Deny!
	for _, d := range r.denies {
		if d.compileErr != nil {
			return false, d.compileErr
		}
		matched, err := evalStatement(d, bag)
		if err != nil {
			return false, err
		}
		if matched {
			return false, nil
		}
	}
	return evalStatement(r.allow, bag)
}

func evalStatement(st compiledStatement, bag domain.ClaimBag) (bool, error) {
	for _, c := range st.conditions {
		if !evalCondition(c, bag) {
			return false, nil
		}
	}
	return true, nil
}

func evalCondition(c compiledCondition, bag domain.ClaimBag) bool {
	reqVals, exists := bag.Values(c.claimKey)
	if c.op == opNull {
		keyIsNull := !exists || len(reqVals) == 0
		for _, wantStr := range c.values {
			wantNull := strings.EqualFold(wantStr, "true")
			if keyIsNull == wantNull {
				return true
			}
		}
		return false
	}

	if !exists || len(reqVals) == 0 {
		// AWS IAM vacuous-truth rules:
		// 1. ForAllValues:* returns TRUE when the request context key is missing or empty!
		// 2. *IfExists returns TRUE when the request context key is missing!
		if c.mod == modForAllValues || c.ifExists {
			return true
		}
		return false
	}

	isNegated := c.op == opStringNotEquals || c.op == opStringNotEqualsIgnoreCase || c.op == opStringNotLike

	switch c.mod {
	case modForAllValues:
		for _, rv := range reqVals {
			if !matchesValueList(c.op, isNegated, rv, c.values) {
				return false
			}
		}
		return true
	case modForAnyValue:
		for _, rv := range reqVals {
			if matchesValueList(c.op, isNegated, rv, c.values) {
				return true
			}
		}
		return false
	default:
		if isNegated {
			// Standard negated IAM operators require ALL request values to not match ANY policy value.
			for _, rv := range reqVals {
				if !matchesValueList(c.op, true, rv, c.values) {
					return false
				}
			}
			return true
		}
		for _, rv := range reqVals {
			if matchesValueList(c.op, false, rv, c.values) {
				return true
			}
		}
		return false
	}
}

func matchesValueList(op baseOp, isNegated bool, reqVal string, policyVals []string) bool {
	if isNegated {
		for _, pv := range policyVals {
			if singlePositiveMatch(op, reqVal, pv) {
				return false
			}
		}
		return true
	}
	for _, pv := range policyVals {
		if singlePositiveMatch(op, reqVal, pv) {
			return true
		}
	}
	return false
}

func singlePositiveMatch(op baseOp, reqVal, policyVal string) bool {
	switch op {
	case opStringEquals, opStringNotEquals:
		return reqVal == policyVal
	case opStringEqualsIgnoreCase, opStringNotEqualsIgnoreCase:
		return strings.EqualFold(reqVal, policyVal)
	case opStringLike, opStringNotLike:
		return policy.MatchGlob(policyVal, reqVal, false)
	default:
		return false
	}
}

func buildHints(allow compiledStatement, denies []compiledStatement) policy.ScopeHints {
	hints := policy.ScopeHints{
		Issuers: slices.Clone(allow.issuers),
	}
	if allow.compileErr != nil {
		return hints
	}

	nonVacuousGuards := make(map[string]bool)
	hasAudGuard := false

	for _, c := range allow.conditions {
		if c.op == opNull {
			for _, v := range c.values {
				if strings.EqualFold(v, "false") {
					nonVacuousGuards[c.claimKey] = true
				}
			}
			continue
		}
		if c.mod != modForAllValues && !c.ifExists {
			nonVacuousGuards[c.claimKey] = true
			if c.claimKey == "aud" && (c.op == opStringEquals || c.op == opStringEqualsIgnoreCase || c.op == opStringLike) {
				hasAudGuard = true
				for _, v := range c.values {
					if !slices.Contains(hints.Audiences, v) {
						hints.Audiences = append(hints.Audiences, v)
					}
				}
			}
		}
	}

	// Check if a Deny statement enforces aud (e.g. Deny when StringNotEquals aud != sts.amazonaws.com)
	for _, d := range denies {
		if d.compileErr != nil {
			continue
		}
		if len(d.conditions) == 1 {
			dc := d.conditions[0]
			if dc.claimKey == "aud" && (dc.op == opStringNotEquals || dc.op == opStringNotEqualsIgnoreCase || dc.op == opStringNotLike) {
				hasAudGuard = true
				for _, v := range dc.values {
					if !slices.Contains(hints.Audiences, v) {
						hints.Audiences = append(hints.Audiences, v)
					}
				}
			}
		}
	}

	hints.MissingAudienceCheck = !hasAudGuard
	if len(hints.Audiences) == 0 {
		hints.Audiences = []string{"sts.amazonaws.com"}
	}

	for _, c := range allow.conditions {
		if (c.mod == modForAllValues || c.ifExists) && !nonVacuousGuards[c.claimKey] {
			if !slices.Contains(hints.VacuousKeys, c.claimKey) {
				hints.VacuousKeys = append(hints.VacuousKeys, c.claimKey)
			}
		}
	}

	// Extract TargetSelectors from positive sub conditions combined with auxiliary claim conditions.
	var subSelectors []policy.TargetSelector
	auxProps := make(map[string]string)
	var auxOrg, auxRepo, auxEnv, auxRef, auxWf string
	var auxOwnerID, auxRepoID int64

	for _, c := range allow.conditions {
		isWildcard := c.op == opStringLike
		isPositive := c.op == opStringEquals || c.op == opStringEqualsIgnoreCase || c.op == opStringLike
		if !isPositive || c.mod == modForAllValues || c.ifExists {
			continue
		}
		switch c.claimKey {
		case "sub":
			for _, v := range c.values {
				subSelectors = append(subSelectors, policy.ParseGitHubSubjectPattern(v, isWildcard))
			}
		case "repository":
			if len(c.values) > 0 {
				v := c.values[0]
				if isWildcard && policy.ContainsWildcard(v) {
					subSelectors = append(subSelectors, policy.ParseGitHubSubjectPattern("repo:"+v+":*", true))
				} else {
					auxRepo = v
					if parts := strings.SplitN(v, "/", 2); len(parts) == 2 {
						auxOrg = parts[0]
					}
				}
			}
		case "repository_owner":
			if len(c.values) > 0 && !(isWildcard && policy.ContainsWildcard(c.values[0])) {
				auxOrg = c.values[0]
			}
		case "repository_id":
			if len(c.values) > 0 {
				if id, err := strconv.ParseInt(c.values[0], 10, 64); err == nil {
					auxRepoID = id
				}
			}
		case "repository_owner_id":
			if len(c.values) > 0 {
				if id, err := strconv.ParseInt(c.values[0], 10, 64); err == nil {
					auxOwnerID = id
				}
			}
		case "environment":
			if len(c.values) > 0 {
				auxEnv = c.values[0]
			}
		case "ref":
			if len(c.values) > 0 {
				auxRef = c.values[0]
			}
		case "job_workflow_ref", "workflow_ref":
			if len(c.values) > 0 {
				auxWf = c.values[0]
			}
		case "ref_protected":
			// Evaluated directly via ClaimBag; prevents treating as org custom property
		case "aud", "iss", "runner_environment", "actor", "event_name", "ref_type", "repository_visibility":
			// Handled via evaluation
		default:
			if len(c.values) > 0 {
				propName := strings.TrimPrefix(c.claimKey, "custom_property:")
				auxProps[propName] = c.values[0]
			}
		}
	}

	if len(subSelectors) == 0 {
		var base policy.TargetSelector
		applyAux(&base, auxOrg, auxRepo, auxEnv, auxRef, auxWf, auxOwnerID, auxRepoID, auxProps)
		if base.Org == "" && base.OwnerID == 0 && base.Repo == "" && base.RepoID == 0 && base.RepoPattern == "" && base.WorkflowRef == "" {
			base.IsOpenSubject = true
		} else if base.Repo == "" && base.RepoID == 0 && base.RepoPattern == "" && base.WorkflowRef == "" {
			base.IsOrgWildcard = true
		}
		hints.Selectors = []policy.TargetSelector{base}
		return hints
	}

	for i := range subSelectors {
		applyAux(&subSelectors[i], auxOrg, auxRepo, auxEnv, auxRef, auxWf, auxOwnerID, auxRepoID, auxProps)
	}
	hints.Selectors = subSelectors
	return hints
}

func applyAux(sel *policy.TargetSelector, org, repo, env, ref, wf string, ownerID, repoID int64, props map[string]string) {
	if sel.Org == "" && org != "" {
		sel.Org = org
	}
	if sel.Repo == "" && repo != "" {
		sel.Repo = repo
		sel.IsOrgWildcard = false
	}
	if sel.Environment == "" && env != "" {
		sel.Environment = env
		if !policy.ContainsWildcard(env) {
			sel.IsBranchWildcard = false
		}
	}
	if sel.Ref == "" && ref != "" {
		sel.Ref = ref
		if !policy.ContainsWildcard(ref) {
			sel.IsBranchWildcard = false
		}
	}
	if sel.WorkflowRef == "" && wf != "" {
		sel.WorkflowRef = wf
		wOrg, wRepo, wRef := policy.ExtractRepoFromWorkflowRef(wf)
		if sel.Org == "" && wOrg != "" {
			sel.Org = wOrg
		}
		if sel.Repo == "" && wRepo != "" && !policy.ContainsWildcard(wRepo) {
			sel.Repo = wRepo
		}
		if sel.Ref == "" && wRef != "" {
			sel.Ref = wRef
		}
	}
	if ownerID > 0 {
		sel.OwnerID = ownerID
	}
	if repoID > 0 {
		sel.RepoID = repoID
		sel.HasImmutableIDPin = true
	}
	if len(props) > 0 {
		if sel.CustomProperties == nil {
			sel.CustomProperties = make(map[string]string, len(props))
		}
		for k, v := range props {
			sel.CustomProperties[k] = v
		}
	}
}
