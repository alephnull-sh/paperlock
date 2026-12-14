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

const (
	MaxPolicyBytes         = 256 * 1024
	maxAWSSelectorBranches = 64
)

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
				allowStmts = append(allowStmts, compiledStatement{
					id:         statementID(idx, st.Sid),
					compileErr: err,
				})
				continue
			}
			allowStmts = append(allowStmts, cs)
		case "deny":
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
		hints, hintErr := buildHints(allow, denyStmts, spec.ProviderClientIDs)
		if hintErr != nil && allow.compileErr == nil {
			allow.compileErr = hintErr
		}
		r := &awsRule{
			roleARN:           spec.RoleARN,
			providerClientIDs: slices.Clone(spec.ProviderClientIDs),
			allow:             allow,
			denies:            denyStmts,
			hints:             hints,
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
	roleARN           string
	providerClientIDs []string
	allow             compiledStatement
	denies            []compiledStatement
	hints             policy.ScopeHints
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
	// AWS STS requires the JWT audience to be registered in the IAM OIDC Provider's ClientIDList.
	if len(r.providerClientIDs) > 0 && len(bag.Audiences) > 0 {
		matchedProviderAud := false
		for _, reqAud := range bag.Audiences {
			if slices.Contains(r.providerClientIDs, reqAud) {
				matchedProviderAud = true
				break
			}
		}
		if !matchedProviderAud {
			return false, nil
		}
	}
	// Explicit Deny overrides Allow. If a Deny statement has an unsupported
	// condition, fail closed into `unverified` rather than ignoring the Deny.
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

func buildHints(allow compiledStatement, denies []compiledStatement, providerClientIDs []string) (policy.ScopeHints, error) {
	hints := policy.ScopeHints{
		Issuers: slices.Clone(allow.issuers),
	}
	if allow.compileErr != nil {
		return hints, nil
	}

	nonVacuousGuards := make(map[string]bool)
	hasStrictAudGuard := false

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
			if len(c.values) > 0 {
				nonVacuousGuards[c.claimKey] = true
			}
			if c.claimKey == "aud" && (c.op == opStringEquals || c.op == opStringEqualsIgnoreCase || c.op == opStringLike) {
				if len(c.values) > 0 {
					condIsStrict := true
					for _, v := range c.values {
						trimmed := strings.TrimSpace(v)
						if trimmed == "" || (c.op == opStringLike && policy.ContainsWildcard(trimmed)) {
							condIsStrict = false
							if hints.LooseAudiencePattern == "" {
								hints.LooseAudiencePattern = trimmed
							}
							sampleAud := instantiateGlobSample(trimmed, "sts.amazonaws.com")
							if !slices.Contains(hints.Audiences, sampleAud) {
								hints.Audiences = append(hints.Audiences, sampleAud)
							}
						} else {
							if !slices.Contains(hints.Audiences, trimmed) {
								hints.Audiences = append(hints.Audiences, trimmed)
							}
						}
					}
					if condIsStrict {
						hasStrictAudGuard = true
					}
				}
			}
		}
	}

	// Check if a Deny statement enforces exact aud (e.g. Deny when StringNotEquals aud != sts.amazonaws.com)
	for _, d := range denies {
		if d.compileErr != nil {
			continue
		}
		if len(d.conditions) == 1 {
			dc := d.conditions[0]
			if dc.claimKey == "aud" && len(dc.values) > 0 &&
				(dc.op == opStringNotEquals || dc.op == opStringNotEqualsIgnoreCase || dc.op == opStringNotLike) {
				strictDeny := true
				for _, v := range dc.values {
					if dc.op == opStringNotLike && policy.ContainsWildcard(v) {
						strictDeny = false
					} else if !slices.Contains(hints.Audiences, v) {
						hints.Audiences = append(hints.Audiences, v)
					}
				}
				if strictDeny {
					hasStrictAudGuard = true
				}
			}
		}
	}

	hints.MissingAudienceCheck = !hasStrictAudGuard
	if len(hints.Audiences) == 0 {
		if len(providerClientIDs) > 0 {
			hints.Audiences = []string{providerClientIDs[0]}
		} else {
			hints.Audiences = []string{"sts.amazonaws.com"}
		}
	} else if hasStrictAudGuard && len(providerClientIDs) > 0 {
		// Verify that at least one policy-required audience is actually registered on the IAM OIDC Provider.
		intersects := false
		for _, aud := range hints.Audiences {
			if slices.Contains(providerClientIDs, aud) {
				intersects = true
				break
			}
		}
		if !intersects {
			hints.AudienceMismatchReason = fmt.Sprintf(
				"IAM trust policy requires aud in %v, which is not registered in the AWS IAM OIDC Provider ClientIDList %v",
				hints.Audiences, providerClientIDs,
			)
		}
	}

	for _, c := range allow.conditions {
		if (c.mod == modForAllValues || c.ifExists) && !nonVacuousGuards[c.claimKey] {
			if !slices.Contains(hints.VacuousKeys, c.claimKey) {
				hints.VacuousKeys = append(hints.VacuousKeys, c.claimKey)
			}
		}
	}

	// Expand positive non-vacuous conditions into bounded DNF TargetSelectors so
	// multi-value arrays (e.g. `"environment": ["prod", "dev"]` or `"repository": ["a", "b"]`)
	// evaluate EVERY allowed target rather than truncating at c.values[0].
	var clauseGroups [][]awsPartialSelector
	hasSubCondition := false
	var opaqueReasons []string

	for _, c := range allow.conditions {
		if c.mod == modForAllValues || c.ifExists || c.op == opNull {
			continue
		}
		isWildcard := c.op == opStringLike
		isPositive := c.op == opStringEquals || c.op == opStringEqualsIgnoreCase || c.op == opStringLike
		if !isPositive {
			// Negated conditions (StringNotEquals/StringNotLike) restrict claims; record if on target claims
			switch c.claimKey {
			case "aud", "iss":
			default:
				opaqueReasons = append(opaqueReasons, fmt.Sprintf("negated condition %s on %q", c.rawOperator, c.claimKey))
			}
			continue
		}

		group, isSub, unhandled := conditionToPartials(c, isWildcard)
		if unhandled != "" {
			opaqueReasons = append(opaqueReasons, unhandled)
			continue
		}
		if isSub {
			hasSubCondition = true
		}
		if len(group) > 0 {
			clauseGroups = append(clauseGroups, group)
		}
	}

	if len(clauseGroups) == 0 {
		base := finalizePartial(awsPartialSelector{}, hasSubCondition)
		hints.Selectors = []policy.TargetSelector{base}
		if len(opaqueReasons) > 0 {
			hints.OpaqueConstraintReason = strings.Join(opaqueReasons, "; ")
		}
		return hints, nil
	}

	combined := []awsPartialSelector{{}}
	for _, group := range clauseGroups {
		next := make([]awsPartialSelector, 0, len(combined)*len(group))
		for _, acc := range combined {
			for _, item := range group {
				merged, ok := mergeAWSPartial(acc, item)
				if !ok {
					continue
				}
				next = append(next, merged)
				if len(next) > maxAWSSelectorBranches {
					return hints, &policy.UnsupportedExpressionError{
						Dialect: "aws-iam",
						Reason:  fmt.Sprintf("trust statement expands beyond %d disjunctive target branches", maxAWSSelectorBranches),
					}
				}
			}
		}
		combined = next
	}

	if len(combined) == 0 {
		// Contradictory positive conditions (e.g. repository == acme/a AND sub == repo:acme/b:...)
		hints.OpaqueConstraintReason = "contradictory positive claim conditions in statement"
		hints.Selectors = []policy.TargetSelector{{IsOpenSubject: false}}
		return hints, nil
	}

	selectors := make([]policy.TargetSelector, 0, len(combined))
	for _, part := range combined {
		selectors = append(selectors, finalizePartial(part, hasSubCondition))
	}
	hints.Selectors = selectors
	if len(opaqueReasons) > 0 {
		hints.OpaqueConstraintReason = strings.Join(opaqueReasons, "; ")
	}
	return hints, nil
}

type awsPartialSelector struct {
	hasSub bool
	sel    policy.TargetSelector
}

func conditionToPartials(c compiledCondition, isWildcard bool) ([]awsPartialSelector, bool, string) {
	if len(c.values) == 0 {
		return nil, false, fmt.Sprintf("empty value list on %q", c.claimKey)
	}

	var out []awsPartialSelector
	switch c.claimKey {
	case "sub":
		for _, v := range c.values {
			out = append(out, awsPartialSelector{
				hasSub: true,
				sel:    policy.ParseGitHubSubjectPattern(v, isWildcard),
			})
		}
		return out, true, ""
	case "repository":
		for _, v := range c.values {
			var sel policy.TargetSelector
			if isWildcard && policy.ContainsWildcard(v) {
				sel = policy.ParseGitHubSubjectPattern("repo:"+v+":*", true)
			} else {
				sel.Repo = v
				if parts := strings.SplitN(v, "/", 2); len(parts) == 2 {
					sel.Org = parts[0]
				}
			}
			out = append(out, awsPartialSelector{sel: sel})
		}
		return out, false, ""
	case "repository_owner":
		for _, v := range c.values {
			var sel policy.TargetSelector
			if isWildcard && policy.ContainsWildcard(v) {
				if v == "*" {
					sel.IsOpenSubject = true
				} else {
					sel.Org = strings.TrimRight(v, "*?")
					sel.RepoPattern = v
					sel.IsUnanchoredOrgPrefix = true
				}
			} else {
				sel.Org = v
			}
			out = append(out, awsPartialSelector{sel: sel})
		}
		return out, false, ""
	case "repository_id":
		for _, v := range c.values {
			var sel policy.TargetSelector
			if id, err := strconv.ParseInt(v, 10, 64); err == nil {
				sel.RepoID = id
				sel.HasImmutableIDPin = true
			} else {
				return nil, false, fmt.Sprintf("non-numeric repository_id pattern %q", v)
			}
			out = append(out, awsPartialSelector{sel: sel})
		}
		return out, false, ""
	case "repository_owner_id":
		for _, v := range c.values {
			var sel policy.TargetSelector
			if id, err := strconv.ParseInt(v, 10, 64); err == nil {
				sel.OwnerID = id
			} else {
				return nil, false, fmt.Sprintf("non-numeric repository_owner_id pattern %q", v)
			}
			out = append(out, awsPartialSelector{sel: sel})
		}
		return out, false, ""
	case "environment":
		for _, v := range c.values {
			sel := policy.TargetSelector{Environment: v}
			if isWildcard && policy.ContainsWildcard(v) {
				sel.IsEnvWildcard = true
			}
			out = append(out, awsPartialSelector{sel: sel})
		}
		return out, false, ""
	case "ref":
		for _, v := range c.values {
			sel := policy.TargetSelector{Ref: v}
			if isWildcard && (v == "*" || v == "refs/*" || v == "refs/heads/*") {
				sel.IsBranchWildcard = true
			}
			out = append(out, awsPartialSelector{sel: sel})
		}
		return out, false, ""
	case "job_workflow_ref", "workflow_ref":
		for _, v := range c.values {
			// Crucial: `job_workflow_ref` identifies the CALLED reusable workflow,
			// NOT the caller repository or caller branch. Do not populate sel.Repo or sel.Ref!
			out = append(out, awsPartialSelector{
				sel: policy.TargetSelector{WorkflowRef: v},
			})
		}
		return out, false, ""
	case "event_name":
		for _, v := range c.values {
			var sel policy.TargetSelector
			if v == "pull_request" {
				sel.AllowsPullRequest = true
			}
			out = append(out, awsPartialSelector{sel: sel})
		}
		return out, false, ""
	case "ref_protected":
		return nil, false, ""
	case "aud", "iss":
		return nil, false, ""
	case "runner_environment", "actor", "ref_type", "repository_visibility":
		return nil, false, fmt.Sprintf("auxiliary claim condition on %q", c.claimKey)
	default:
		propName := strings.TrimPrefix(c.claimKey, "custom_property:")
		for _, v := range c.values {
			out = append(out, awsPartialSelector{
				sel: policy.TargetSelector{
					CustomProperties: map[string]string{propName: v},
				},
			})
		}
		return out, false, ""
	}
}

func mergeAWSPartial(a, b awsPartialSelector) (awsPartialSelector, bool) {
	out := a
	out.hasSub = a.hasSub || b.hasSub
	s := b.sel

	if s.Org != "" {
		if out.sel.Org != "" && !strings.EqualFold(out.sel.Org, s.Org) && !out.sel.IsUnanchoredOrgPrefix && !s.IsUnanchoredOrgPrefix {
			return out, false
		}
		if out.sel.Org == "" || out.sel.IsUnanchoredOrgPrefix {
			out.sel.Org = s.Org
			if !s.IsUnanchoredOrgPrefix {
				out.sel.IsUnanchoredOrgPrefix = false
			}
		}
	}
	if s.OwnerID > 0 {
		if out.sel.OwnerID > 0 && out.sel.OwnerID != s.OwnerID {
			return out, false
		}
		out.sel.OwnerID = s.OwnerID
	}
	if s.Repo != "" {
		if out.sel.Repo != "" && !strings.EqualFold(out.sel.Repo, s.Repo) {
			return out, false
		}
		out.sel.Repo = s.Repo
		out.sel.IsOrgWildcard = false
		out.sel.IsUnanchoredRepoPrefix = false
	}
	if s.RepoPattern != "" && out.sel.Repo == "" {
		out.sel.RepoPattern = s.RepoPattern
	}
	if s.RepoID > 0 {
		if out.sel.RepoID > 0 && out.sel.RepoID != s.RepoID {
			return out, false
		}
		out.sel.RepoID = s.RepoID
	}
	if s.Environment != "" {
		if out.sel.Environment != "" && out.sel.Environment != s.Environment && !policy.ContainsWildcard(out.sel.Environment) && !policy.ContainsWildcard(s.Environment) {
			return out, false
		}
		out.sel.Environment = s.Environment
		if !s.IsEnvWildcard {
			out.sel.IsBranchWildcard = false
		}
	}
	if s.Ref != "" {
		if out.sel.Ref != "" && out.sel.Ref != "*" && s.Ref != "*" && out.sel.Ref != s.Ref && !policy.ContainsWildcard(out.sel.Ref) && !policy.ContainsWildcard(s.Ref) {
			return out, false
		}
		if out.sel.Ref == "" || out.sel.Ref == "*" {
			out.sel.Ref = s.Ref
		}
		if !policy.ContainsWildcard(s.Ref) {
			out.sel.IsBranchWildcard = false
		}
	}
	if s.WorkflowRef != "" {
		out.sel.WorkflowRef = s.WorkflowRef
	}
	if s.AllowsPullRequest {
		out.sel.AllowsPullRequest = true
	}
	if s.ExpectsImmutableSub != nil {
		out.sel.ExpectsImmutableSub = s.ExpectsImmutableSub
	}
	if s.HasImmutableIDPin {
		out.sel.HasImmutableIDPin = true
	}
	out.sel.IsOpenSubject = out.sel.IsOpenSubject || s.IsOpenSubject
	if out.sel.Repo == "" {
		out.sel.IsUnanchoredOrgPrefix = out.sel.IsUnanchoredOrgPrefix || s.IsUnanchoredOrgPrefix
		out.sel.IsOrgWildcard = out.sel.IsOrgWildcard || s.IsOrgWildcard
		out.sel.IsUnanchoredRepoPrefix = out.sel.IsUnanchoredRepoPrefix || s.IsUnanchoredRepoPrefix
	}
	if out.sel.Environment == "" && (out.sel.Ref == "" || policy.ContainsWildcard(out.sel.Ref)) {
		out.sel.IsBranchWildcard = out.sel.IsBranchWildcard || s.IsBranchWildcard
	}
	out.sel.IsEnvWildcard = out.sel.IsEnvWildcard || s.IsEnvWildcard

	if len(s.CustomProperties) > 0 {
		if out.sel.CustomProperties == nil {
			out.sel.CustomProperties = make(map[string]string, len(s.CustomProperties))
		} else {
			out.sel.CustomProperties = cloneStringMap(out.sel.CustomProperties)
		}
		for k, v := range s.CustomProperties {
			out.sel.CustomProperties[k] = v
		}
	}
	return out, true
}

func finalizePartial(p awsPartialSelector, hasSub bool) policy.TargetSelector {
	sel := p.sel
	if sel.Org != "" || sel.OwnerID > 0 || sel.Repo != "" || sel.RepoID > 0 || sel.RepoPattern != "" {
		sel.IsOpenSubject = false
	}
	if !hasSub && !p.hasSub {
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
	return sel
}

func cloneStringMap(m map[string]string) map[string]string {
	out := make(map[string]string, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

func instantiateGlobSample(pattern, fallback string) string {
	if pattern == "" || pattern == "*" {
		return fallback
	}
	s := strings.ReplaceAll(pattern, "*", "sts.amazonaws.com")
	s = strings.ReplaceAll(s, "?", "a")
	return s
}
