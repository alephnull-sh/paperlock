package gcppolicy

import (
	"fmt"
	"slices"
	"strings"
	"sync"

	"cel.dev/cel-go/cel"
	"cel.dev/cel-go/common/types"
	"cel.dev/cel-go/ext"
	"github.com/alephnull-sh/paperlock/internal/domain"
	"github.com/alephnull-sh/paperlock/internal/policy"
)

const celEvalCostLimit = 10_000

var (
	celEnvOnce sync.Once
	celMapEnv  *cel.Env
	celCondEnv *cel.Env
	celEnvErr  error
)

func initCELEnvs() error {
	celEnvOnce.Do(func() {
		celMapEnv, celEnvErr = cel.NewEnv(
			cel.Variable("assertion", cel.MapType(cel.StringType, cel.DynType)),
			ext.Strings(),
		)
		if celEnvErr != nil {
			return
		}
		celCondEnv, celEnvErr = cel.NewEnv(
			cel.Variable("assertion", cel.MapType(cel.StringType, cel.DynType)),
			cel.Variable("attribute", cel.MapType(cel.StringType, cel.DynType)),
			cel.Variable("google", cel.MapType(cel.StringType, cel.DynType)),
			ext.Strings(),
		)
	})
	return celEnvErr
}

// Compile compiles a GCP Workload Identity Pool Provider intersected with its
// IAM bindings (`principal://` and `principalSet://`) into CompiledRules.
func Compile(spec *domain.GCPWorkloadTrust) ([]policy.CompiledRule, error) {
	if spec == nil {
		return nil, nil
	}
	normIssuer := strings.TrimRight(strings.TrimSpace(spec.IssuerURI), "/")
	if !strings.EqualFold(normIssuer, domain.GitHubActionsIssuer) {
		return nil, nil
	}
	if err := initCELEnvs(); err != nil {
		return nil, fmt.Errorf("initialize cel environment: %w", err)
	}

	prov := compileProvider(spec)

	if len(spec.Bindings) == 0 {
		// Standalone provider candidate (e.g. Terraform plan without separate IAM binding in same module)
		r := buildRule(prov, -1, domain.GCPIAMBinding{
			Role:   "standalone-provider",
			Member: "*",
		})
		return []policy.CompiledRule{r}, nil
	}

	rules := make([]policy.CompiledRule, 0, len(spec.Bindings))
	for idx, b := range spec.Bindings {
		rules = append(rules, buildRule(prov, idx, b))
	}
	return rules, nil
}

type compiledProvider struct {
	spec        *domain.GCPWorkloadTrust
	audiences   []string
	attrProgs   map[string]cel.Program
	attrToClaim map[string]string
	condProg    cel.Program
	condCS      []claimConstraint
	compileErr  error
}

func compileProvider(spec *domain.GCPWorkloadTrust) *compiledProvider {
	cp := &compiledProvider{
		spec:        spec,
		audiences:   resolveAudiences(spec),
		attrProgs:   make(map[string]cel.Program, len(spec.AttributeMap)),
		attrToClaim: make(map[string]string, len(spec.AttributeMap)),
	}

	keys := make([]string, 0, len(spec.AttributeMap))
	for k := range spec.AttributeMap {
		keys = append(keys, k)
	}
	slices.Sort(keys)

	for _, attrKey := range keys {
		exprStr := strings.TrimSpace(spec.AttributeMap[attrKey])
		if exprStr == "" {
			continue
		}
		ast, issues := celMapEnv.Compile(exprStr)
		if issues != nil && issues.Err() != nil {
			cp.compileErr = &policy.UnsupportedExpressionError{
				Dialect: "gcp-wif-cel",
				Reason:  fmt.Sprintf("attributeMapping[%q] compile error: %v", attrKey, issues.Err()),
			}
			return cp
		}
		prog, err := celMapEnv.Program(ast, cel.CostLimit(celEvalCostLimit))
		if err != nil {
			cp.compileErr = &policy.UnsupportedExpressionError{
				Dialect: "gcp-wif-cel",
				Reason:  fmt.Sprintf("attributeMapping[%q] program error: %v", attrKey, err),
			}
			return cp
		}
		cp.attrProgs[attrKey] = prog
		if srcClaim, ok := resolveAttributeSource(ast); ok {
			cp.attrToClaim[attrKey] = srcClaim
		}
	}

	condStr := strings.TrimSpace(spec.Condition)
	if condStr != "" {
		ast, issues := celCondEnv.Compile(condStr)
		if issues != nil && issues.Err() != nil {
			cp.compileErr = &policy.UnsupportedExpressionError{
				Dialect: "gcp-wif-cel",
				Reason:  fmt.Sprintf("attributeCondition compile error: %v", issues.Err()),
			}
			return cp
		}
		if ast.OutputType() != cel.BoolType && ast.OutputType() != cel.DynType {
			cp.compileErr = &policy.UnsupportedExpressionError{
				Dialect: "gcp-wif-cel",
				Reason:  fmt.Sprintf("attributeCondition must return bool, got %v", ast.OutputType()),
			}
			return cp
		}
		prog, err := celCondEnv.Program(ast, cel.CostLimit(celEvalCostLimit))
		if err != nil {
			cp.compileErr = &policy.UnsupportedExpressionError{
				Dialect: "gcp-wif-cel",
				Reason:  fmt.Sprintf("attributeCondition program error: %v", err),
			}
			return cp
		}
		cp.condProg = prog
		cp.condCS = extractConditionConstraints(ast, cp.attrToClaim)
	}

	return cp
}

func resolveAudiences(spec *domain.GCPWorkloadTrust) []string {
	if len(spec.AllowedAuds) > 0 {
		return slices.Clone(spec.AllowedAuds)
	}
	proj := spec.ProjectNumber
	if proj == "" {
		proj = spec.ProjectID
	}
	if proj == "" {
		proj = "0"
	}
	pool := spec.PoolID
	if pool == "" {
		pool = "default"
	}
	prov := spec.ProviderID
	if prov == "" {
		prov = "github"
	}
	defaultURI := fmt.Sprintf("https://iam.googleapis.com/projects/%s/locations/global/workloadIdentityPools/%s/providers/%s", proj, pool, prov)
	noScheme := strings.TrimPrefix(defaultURI, "https:")
	return []string{defaultURI, noScheme}
}

type bindingFilterKind int

const (
	bindingAllInPool bindingFilterKind = iota
	bindingExactSubject
	bindingExactAttribute
)

type gcpRule struct {
	id          string
	desc        string
	disabled    bool
	prov        *compiledProvider
	filterKind  bindingFilterKind
	filterKey   string // e.g. "google.subject" or "attribute.repository"
	filterValue string
	compileErr  error
	hints       policy.ScopeHints
}

func (r *gcpRule) ID() string               { return r.id }
func (r *gcpRule) Description() string      { return r.desc }
func (r *gcpRule) Disabled() bool           { return r.disabled }
func (r *gcpRule) Hints() policy.ScopeHints { return r.hints }

func buildRule(prov *compiledProvider, idx int, b domain.GCPIAMBinding) *gcpRule {
	id := fmt.Sprintf("%s-binding-%d", prov.spec.ProviderID, idx)
	if idx < 0 {
		id = fmt.Sprintf("provider-%s", prov.spec.ProviderID)
	}
	r := &gcpRule{
		id:         id,
		desc:       fmt.Sprintf("GCP WIF %s (%s)", prov.spec.ProviderID, b.Role),
		disabled:   prov.spec.Disabled,
		prov:       prov,
		compileErr: prov.compileErr,
	}

	if strings.TrimSpace(b.Condition) != "" && r.compileErr == nil {
		r.compileErr = &policy.UnsupportedExpressionError{
			Dialect: "gcp-iam-condition",
			Reason:  "conditional IAM binding on WIF principal cannot be proven statically",
		}
	}

	kind, fKey, fVal, parseErr := parsePrincipalMember(b.Member)
	if parseErr != nil && r.compileErr == nil {
		r.compileErr = parseErr
	}
	r.filterKind = kind
	r.filterKey = fKey
	r.filterValue = fVal

	cs := slices.Clone(prov.condCS)
	switch kind {
	case bindingExactSubject:
		if srcClaim, ok := prov.attrToClaim["google.subject"]; ok {
			cs = append(cs, claimConstraint{claim: srcClaim, op: "eq", val: fVal})
		}
	case bindingExactAttribute:
		if srcClaim, ok := prov.attrToClaim[fKey]; ok {
			cs = append(cs, claimConstraint{claim: srcClaim, op: "eq", val: fVal})
		}
	}

	sel := constraintsToSelector(cs)
	r.hints = policy.ScopeHints{
		Issuers:              []string{domain.GitHubActionsIssuer},
		Audiences:            slices.Clone(prov.audiences),
		MissingAudienceCheck: false, // GCP WIF always enforces either allowedAudiences or the canonical provider URI
		Selectors:            []policy.TargetSelector{sel},
	}
	return r
}

// parsePrincipalMember parses GCP WIF IAM binding strings:
//   - `principal://iam.googleapis.com/projects/.../workloadIdentityPools/<pool>/subject/<sub>`
//   - `principalSet://iam.googleapis.com/projects/.../workloadIdentityPools/<pool>/*`
//   - `principalSet://iam.googleapis.com/projects/.../workloadIdentityPools/<pool>/attribute.<name>/<val>`
func parsePrincipalMember(member string) (bindingFilterKind, string, string, error) {
	m := strings.TrimSpace(member)
	if m == "" || m == "*" {
		return bindingAllInPool, "", "", nil
	}

	const marker = "/workloadIdentityPools/"
	idx := strings.Index(m, marker)
	if idx == -1 {
		return bindingAllInPool, "", "", &policy.UnsupportedExpressionError{
			Dialect: "gcp-wif-binding",
			Reason:  fmt.Sprintf("unrecognized GCP WIF member principal %q", m),
		}
	}
	afterPools := m[idx+len(marker):]
	slashIdx := strings.IndexByte(afterPools, '/')
	if slashIdx == -1 {
		return bindingAllInPool, "", "", &policy.UnsupportedExpressionError{
			Dialect: "gcp-wif-binding",
			Reason:  fmt.Sprintf("missing subject or attribute suffix in %q", m),
		}
	}
	tail := afterPools[slashIdx+1:]

	switch {
	case strings.HasPrefix(m, "principal://"):
		if strings.HasPrefix(tail, "subject/") {
			return bindingExactSubject, "google.subject", strings.TrimPrefix(tail, "subject/"), nil
		}
		return bindingAllInPool, "", "", &policy.UnsupportedExpressionError{
			Dialect: "gcp-wif-binding",
			Reason:  fmt.Sprintf("unsupported principal:// suffix %q", tail),
		}
	case strings.HasPrefix(m, "principalSet://"):
		if tail == "*" {
			return bindingAllInPool, "", "", nil
		}
		if strings.HasPrefix(tail, "attribute.") {
			attrSlash := strings.IndexByte(tail, '/')
			if attrSlash == -1 {
				return bindingAllInPool, "", "", &policy.UnsupportedExpressionError{
					Dialect: "gcp-wif-binding",
					Reason:  fmt.Sprintf("malformed attribute principalSet %q", m),
				}
			}
			attrKey := tail[:attrSlash] // e.g. "attribute.repository"
			attrVal := tail[attrSlash+1:]
			return bindingExactAttribute, attrKey, attrVal, nil
		}
		return bindingAllInPool, "", "", &policy.UnsupportedExpressionError{
			Dialect: "gcp-wif-binding",
			Reason:  fmt.Sprintf("unsupported principalSet:// suffix %q", tail),
		}
	default:
		return bindingAllInPool, "", "", &policy.UnsupportedExpressionError{
			Dialect: "gcp-wif-binding",
			Reason:  fmt.Sprintf("unrecognized member prefix in %q", m),
		}
	}
}

func (r *gcpRule) Evaluate(bag domain.ClaimBag) (bool, error) {
	if r.disabled {
		return false, nil
	}
	if r.compileErr != nil {
		return false, r.compileErr
	}
	if !strings.EqualFold(strings.TrimRight(bag.Issuer, "/"), domain.GitHubActionsIssuer) {
		return false, nil
	}

	// Audience check
	matchedAud := false
	for _, reqAud := range bag.Audiences {
		normReq := strings.TrimPrefix(reqAud, "https:")
		for _, allowed := range r.prov.audiences {
			if reqAud == allowed || normReq == allowed {
				matchedAud = true
				break
			}
		}
		if matchedAud {
			break
		}
	}
	if !matchedAud {
		return false, nil
	}

	assertionMap := bag.CELAssertionMap()
	mappedAll := make(map[string]any, len(r.prov.attrProgs))
	attrVars := make(map[string]any, len(r.prov.attrProgs))
	googleVars := make(map[string]any, 2)

	for attrKey, prog := range r.prov.attrProgs {
		out, _, err := prog.Eval(map[string]any{
			"assertion": assertionMap,
		})
		if err != nil {
			if isMissingKeyCELError(err) {
				// Optional claim missing on this token -> attribute remains unset
				continue
			}
			return false, &policy.UnsupportedExpressionError{
				Dialect: "gcp-wif-cel",
				Reason:  fmt.Sprintf("attributeMapping[%q] runtime error: %v", attrKey, err),
			}
		}
		nativeVal := out.Value()
		mappedAll[attrKey] = nativeVal
		if strings.HasPrefix(attrKey, "attribute.") {
			attrVars[strings.TrimPrefix(attrKey, "attribute.")] = nativeVal
		} else if strings.HasPrefix(attrKey, "google.") {
			googleVars[strings.TrimPrefix(attrKey, "google.")] = nativeVal
		}
	}

	if r.prov.condProg != nil {
		out, _, err := r.prov.condProg.Eval(map[string]any{
			"assertion": assertionMap,
			"attribute": attrVars,
			"google":    googleVars,
		})
		if err != nil {
			if isMissingKeyCELError(err) {
				return false, nil
			}
			return false, &policy.UnsupportedExpressionError{
				Dialect: "gcp-wif-cel",
				Reason:  fmt.Sprintf("attributeCondition runtime error: %v", err),
			}
		}
		if out != types.True {
			return false, nil
		}
	}

	// Evaluate IAM binding constraint against mapped attributes
	switch r.filterKind {
	case bindingAllInPool:
		return true, nil
	case bindingExactSubject, bindingExactAttribute:
		val, exists := mappedAll[r.filterKey]
		if !exists || val == nil {
			return false, nil
		}
		return mappedValueMatches(val, r.filterValue), nil
	default:
		return false, nil
	}
}

func isMissingKeyCELError(err error) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	return strings.Contains(msg, "no such key:") || strings.Contains(msg, "no such attribute")
}

func mappedValueMatches(val any, want string) bool {
	switch v := val.(type) {
	case string:
		return v == want
	case []string:
		return slices.Contains(v, want)
	case []any:
		for _, elem := range v {
			if fmt.Sprint(elem) == want {
				return true
			}
		}
		return false
	default:
		return fmt.Sprint(v) == want
	}
}
