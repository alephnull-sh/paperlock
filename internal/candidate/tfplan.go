package candidate

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/alephnull-sh/paperlock/internal/domain"
	awspolicy "github.com/alephnull-sh/paperlock/internal/policy/aws"
	azurepolicy "github.com/alephnull-sh/paperlock/internal/policy/azure"
	gcppolicy "github.com/alephnull-sh/paperlock/internal/policy/gcp"
	awsprovider "github.com/alephnull-sh/paperlock/internal/providers/aws"
)

type tfPlanDoc struct {
	FormatVersion   string             `json:"format_version"`
	PlannedValues   *tfPlannedValues   `json:"planned_values"`
	ResourceChanges []tfResourceChange `json:"resource_changes"`
	Configuration   *tfConfiguration   `json:"configuration"`
}

type tfPlannedValues struct {
	RootModule *tfModule `json:"root_module"`
}

type tfModule struct {
	Resources    []tfPlannedResource `json:"resources"`
	ChildModules []tfModule          `json:"child_modules"`
}

type tfPlannedResource struct {
	Address string         `json:"address"`
	Mode    string         `json:"mode"` // "managed" or "data"
	Type    string         `json:"type"`
	Name    string         `json:"name"`
	Values  map[string]any `json:"values"`
}

type tfResourceChange struct {
	Address string `json:"address"`
	Mode    string `json:"mode"`
	Type    string `json:"type"`
	Name    string `json:"name"`
	Change  struct {
		Actions      []string       `json:"actions"`
		After        map[string]any `json:"after"`
		AfterUnknown map[string]any `json:"after_unknown"`
	} `json:"change"`
}

type tfConfiguration struct {
	RootModule *tfConfigModule `json:"root_module"`
}

type tfConfigModule struct {
	Resources   []tfConfigResource      `json:"resources"`
	ModuleCalls map[string]tfConfigCall `json:"module_calls"`
}

type tfConfigCall struct {
	Module *tfConfigModule `json:"module"`
}

type tfConfigResource struct {
	Address     string                  `json:"address"`
	Mode        string                  `json:"mode"`
	Type        string                  `json:"type"`
	Name        string                  `json:"name"`
	Expressions map[string]tfConfigExpr `json:"expressions"`
}

type tfConfigExpr struct {
	ConstantValue any
	References    []string
	Raw           json.RawMessage
}

func (e *tfConfigExpr) UnmarshalJSON(data []byte) error {
	e.Raw = append(e.Raw[:0], data...)
	var rawVal any
	if err := json.Unmarshal(data, &rawVal); err != nil {
		return err
	}
	if m, ok := rawVal.(map[string]any); ok {
		if cv, hasCV := m["constant_value"]; hasCV {
			e.ConstantValue = cv
		}
	}
	e.References = collectNestedReferences(rawVal, nil)
	return nil
}

func (e tfConfigExpr) MarshalJSON() ([]byte, error) {
	if len(e.Raw) > 0 {
		return e.Raw, nil
	}
	return json.Marshal(struct {
		ConstantValue any      `json:"constant_value,omitempty"`
		References    []string `json:"references,omitempty"`
	}{
		ConstantValue: e.ConstantValue,
		References:    e.References,
	})
}

func collectNestedReferences(v any, dst []string) []string {
	switch typed := v.(type) {
	case map[string]any:
		if refs, ok := typed["references"].([]any); ok {
			for _, item := range refs {
				if s, ok := item.(string); ok && s != "" {
					dst = appendUniqueStr(dst, s)
				}
			}
		}
		for k, child := range typed {
			if k == "references" || k == "constant_value" {
				continue
			}
			dst = collectNestedReferences(child, dst)
		}
	case []any:
		for _, item := range typed {
			dst = collectNestedReferences(item, dst)
		}
	}
	return dst
}

type plannedRecord struct {
	address string
	resType string
	name    string
	values  map[string]any
	unknown map[string]any
}

func parseTerraformPlan(source string, raw []byte) ([]domain.CloudIdentity, error) {
	var plan tfPlanDoc
	if err := json.Unmarshal(raw, &plan); err != nil {
		return nil, fmt.Errorf("parse terraform plan JSON %s: %w", source, err)
	}

	configByAddr := make(map[string]tfConfigResource)
	if plan.Configuration != nil && plan.Configuration.RootModule != nil {
		indexConfigResources("", plan.Configuration.RootModule, configByAddr)
	}

	recordsByAddr := make(map[string]plannedRecord)
	if plan.PlannedValues != nil && plan.PlannedValues.RootModule != nil {
		collectModuleResources(plan.PlannedValues.RootModule, recordsByAddr)
	}

	for _, rc := range plan.ResourceChanges {
		if rc.Mode != "" && rc.Mode != "managed" {
			continue
		}
		if isDeleteOnly(rc.Change.Actions) {
			delete(recordsByAddr, rc.Address)
			continue
		}
		recordsByAddr[rc.Address] = plannedRecord{
			address: rc.Address,
			resType: rc.Type,
			name:    rc.Name,
			values:  rc.Change.After,
			unknown: rc.Change.AfterUnknown,
		}
	}

	addrs := make([]string, 0, len(recordsByAddr))
	for addr := range recordsByAddr {
		addrs = append(addrs, addr)
	}
	slices.Sort(addrs)

	// Index AWS role names/addresses so attachments & inline policies resolve even on name_prefix roles.
	roleAddrByName := make(map[string]string)
	for _, addr := range addrs {
		rec := recordsByAddr[addr]
		if rec.resType == "aws_iam_role" {
			if rn := strVal(rec.values, "name"); rn != "" {
				roleAddrByName[rn] = addr
			}
		}
	}

	awsAttachmentsByKey := make(map[string][]string)
	awsInlineDocsByKey := make(map[string][]string)
	gcpPoolBindings := make(map[string][]domain.GCPIAMBinding)
	gcpPoolBindingAddrs := make(map[string][]string)
	hasUnknownWIFBinding := false
	var unknownWIFBindingAddrs []string

	for _, addr := range addrs {
		rec := recordsByAddr[addr]
		cfg := configByAddr[addr]
		switch rec.resType {
		case "aws_iam_role_policy_attachment":
			polARN := strVal(rec.values, "policy_arn")
			if polARN == "" {
				continue
			}
			if roleName := strVal(rec.values, "role"); roleName != "" {
				awsAttachmentsByKey[roleName] = append(awsAttachmentsByKey[roleName], polARN)
				if rAddr, ok := roleAddrByName[roleName]; ok {
					awsAttachmentsByKey[rAddr] = append(awsAttachmentsByKey[rAddr], polARN)
				}
			}
			for _, refAddr := range referencedAWSRoleAddrs(addr, cfg.Expressions["role"].References) {
				awsAttachmentsByKey[refAddr] = append(awsAttachmentsByKey[refAddr], polARN)
			}

		case "aws_iam_role_policy":
			polDoc := strings.TrimSpace(strVal(rec.values, "policy"))
			if polDoc == "" {
				continue
			}
			if roleName := strVal(rec.values, "role"); roleName != "" {
				awsInlineDocsByKey[roleName] = append(awsInlineDocsByKey[roleName], polDoc)
				if rAddr, ok := roleAddrByName[roleName]; ok {
					awsInlineDocsByKey[rAddr] = append(awsInlineDocsByKey[rAddr], polDoc)
				}
			}
			for _, refAddr := range referencedAWSRoleAddrs(addr, cfg.Expressions["role"].References) {
				awsInlineDocsByKey[refAddr] = append(awsInlineDocsByKey[refAddr], polDoc)
			}

		case "google_service_account_iam_member", "google_project_iam_member":
			role := strVal(rec.values, "role")
			if hasUnknownInKey(rec.unknown, "member") && isLikelyWIFBinding(role, cfg) {
				hasUnknownWIFBinding = true
				unknownWIFBindingAddrs = append(unknownWIFBindingAddrs, addr)
				continue
			}
			member := strVal(rec.values, "member")
			cond := extractTFGCPIAMCondition(rec.values)
			if poolID := recordGCPMemberBinding(gcpPoolBindings, role, member, cond); poolID != "" {
				gcpPoolBindingAddrs[poolID] = appendUniqueStr(gcpPoolBindingAddrs[poolID], addr)
			}

		case "google_service_account_iam_binding", "google_project_iam_binding":
			role := strVal(rec.values, "role")
			if hasUnknownInKey(rec.unknown, "members") && isLikelyWIFBinding(role, cfg) {
				hasUnknownWIFBinding = true
				unknownWIFBindingAddrs = append(unknownWIFBindingAddrs, addr)
				continue
			}
			cond := extractTFGCPIAMCondition(rec.values)
			for _, m := range strSliceVal(rec.values, "members") {
				if poolID := recordGCPMemberBinding(gcpPoolBindings, role, m, cond); poolID != "" {
					gcpPoolBindingAddrs[poolID] = appendUniqueStr(gcpPoolBindingAddrs[poolID], addr)
				}
			}

		case "google_service_account_iam_policy", "google_project_iam_policy":
			if hasUnknownInKey(rec.unknown, "policy_data") && isLikelyWIFBinding("", cfg) {
				hasUnknownWIFBinding = true
				unknownWIFBindingAddrs = append(unknownWIFBindingAddrs, addr)
				continue
			}
			polData := strVal(rec.values, "policy_data")
			if polData != "" {
				var parsed struct {
					Bindings []struct {
						Role    string   `json:"role"`
						Members []string `json:"members"`
					} `json:"bindings"`
				}
				if json.Unmarshal([]byte(polData), &parsed) == nil {
					for _, b := range parsed.Bindings {
						for _, m := range b.Members {
							if poolID := recordGCPMemberBinding(gcpPoolBindings, b.Role, m, ""); poolID != "" {
								gcpPoolBindingAddrs[poolID] = appendUniqueStr(gcpPoolBindingAddrs[poolID], addr)
							}
						}
					}
				}
			}
		}
	}

	var out []domain.CloudIdentity
	consumedGCPPools := make(map[string]bool)
	sawGCPProvider := false

	for _, addr := range addrs {
		rec := recordsByAddr[addr]
		loc := fmt.Sprintf("%s#%s", source, rec.address)

		switch rec.resType {
		case "aws_iam_role":
			if id, ok := extractTFAWSRole(loc, rec, configByAddr, awsAttachmentsByKey, awsInlineDocsByKey); ok {
				out = append(out, id)
			}
		case "azuread_application_federated_identity_credential":
			if id, ok := extractTFAzureClassicFIC(loc, rec); ok {
				out = append(out, id)
			}
		case "azuread_application_flexible_federated_identity_credential":
			if id, ok := extractTFAzureFlexibleFIC(loc, rec); ok {
				out = append(out, id)
			}
		case "azurerm_federated_identity_credential":
			if id, ok := extractTFAzureRMFIC(loc, rec); ok {
				out = append(out, id)
			}
		case "azapi_resource", "azapi_update_resource":
			if id, ok := extractTFAzAPIFIC(loc, rec); ok {
				out = append(out, id)
			}
		case "google_iam_workload_identity_pool_provider":
			sawGCPProvider = true
			if id, poolKey, ok := extractTFGCPProvider(loc, rec, gcpPoolBindings, hasUnknownWIFBinding); ok {
				if poolKey != "" {
					consumedGCPPools[poolKey] = true
				}
				out = append(out, id)
			}
		}
	}

	// Emit unverified identities for standalone GCP WIF IAM bindings whose pool
	// provider lives outside this Terraform plan (e.g. remote state / shared auth workspace).
	orphanPools := make([]string, 0, len(gcpPoolBindings))
	for poolKey := range gcpPoolBindings {
		if !consumedGCPPools[poolKey] {
			orphanPools = append(orphanPools, poolKey)
		}
	}
	slices.Sort(orphanPools)
	for _, poolKey := range orphanPools {
		bindingAddrs := gcpPoolBindingAddrs[poolKey]
		firstAddr := "google_iam_binding"
		if len(bindingAddrs) > 0 {
			firstAddr = bindingAddrs[0]
		}
		out = append(out, domain.CloudIdentity{
			Provider:         domain.ProviderGCP,
			ID:               fmt.Sprintf("gcp:tf/%s (external-pool:%s)", firstAddr, poolKey),
			Name:             poolKey,
			Kind:             "terraform-gcp-wif-binding",
			SourceLocation:   fmt.Sprintf("%s#%s", source, firstAddr),
			UnverifiedReason: fmt.Sprintf("Terraform plan modifies GCP Workload Identity Pool %q IAM binding(s) (%s), while the pool provider definition is external to this plan; verify post-apply live state or include the provider resource", poolKey, strings.Join(bindingAddrs, ", ")),
		})
	}

	// Emit unverified identities if WIF IAM bindings had uncomputed `member` attributes
	// and no provider resource in the same plan already captured them.
	if hasUnknownWIFBinding && !sawGCPProvider {
		for _, bAddr := range unknownWIFBindingAddrs {
			out = append(out, domain.CloudIdentity{
				Provider:         domain.ProviderGCP,
				ID:               fmt.Sprintf("gcp:tf/%s", bAddr),
				Name:             bAddr,
				Kind:             "terraform-gcp-wif-binding",
				SourceLocation:   fmt.Sprintf("%s#%s", source, bAddr),
				UnverifiedReason: fmt.Sprintf("Terraform resource %s has an uncomputed (after_unknown) WIF member principal at plan time", bAddr),
			})
		}
	}

	return out, nil
}

func indexConfigResources(prefix string, mod *tfConfigModule, dst map[string]tfConfigResource) {
	if mod == nil {
		return
	}
	for _, r := range mod.Resources {
		addr := r.Address
		if prefix != "" {
			addr = prefix + "." + r.Address
		}
		cp := r
		cp.Address = addr
		dst[addr] = cp
	}
	for callName, call := range mod.ModuleCalls {
		childPrefix := "module." + callName
		if prefix != "" {
			childPrefix = prefix + "." + childPrefix
		}
		indexConfigResources(childPrefix, call.Module, dst)
	}
}

func referencedAWSRoleAddrs(selfAddr string, refs []string) []string {
	modPrefix := ""
	if idx := strings.LastIndex(selfAddr, "aws_iam_role_policy"); idx > 0 {
		modPrefix = strings.TrimSuffix(selfAddr[:idx], ".")
	}
	var out []string
	for _, r := range refs {
		if strings.HasPrefix(r, "aws_iam_role.") {
			parts := strings.Split(r, ".")
			if len(parts) >= 2 {
				base := parts[0] + "." + parts[1]
				if modPrefix != "" {
					base = modPrefix + "." + base
				}
				out = appendUniqueStr(out, base)
			}
		}
	}
	return out
}

func isLikelyWIFBinding(role string, cfg tfConfigResource) bool {
	lowerRole := strings.ToLower(role)
	if strings.Contains(lowerRole, "workloadidentityuser") {
		return true
	}
	for _, expr := range cfg.Expressions {
		for _, ref := range expr.References {
			if strings.Contains(strings.ToLower(ref), "workload_identity_pool") {
				return true
			}
		}
		if s, ok := expr.ConstantValue.(string); ok && strings.Contains(s, "workloadIdentityPools/") {
			return true
		}
	}
	return false
}

func collectModuleResources(mod *tfModule, dst map[string]plannedRecord) {
	if mod == nil {
		return
	}
	for _, r := range mod.Resources {
		if r.Mode != "" && r.Mode != "managed" {
			continue
		}
		dst[r.Address] = plannedRecord{
			address: r.Address,
			resType: r.Type,
			name:    r.Name,
			values:  r.Values,
		}
	}
	for i := range mod.ChildModules {
		collectModuleResources(&mod.ChildModules[i], dst)
	}
}

func isDeleteOnly(actions []string) bool {
	return len(actions) == 1 && actions[0] == "delete"
}

// hasUnknownInKey recursively checks whether `unknown[key]` contains any true
// boolean marker, handling scalar booleans, nested maps (`azapi_resource.body`,
// `attribute_mapping`), and nested lists (`oidc` blocks).
func hasUnknownInKey(unknown map[string]any, key string) bool {
	if unknown == nil {
		return false
	}
	v, ok := unknown[key]
	if !ok || v == nil {
		return false
	}
	return hasAnyUnknownValue(v)
}

func hasAnyUnknownValue(v any) bool {
	switch val := v.(type) {
	case bool:
		return val
	case map[string]any:
		for _, child := range val {
			if hasAnyUnknownValue(child) {
				return true
			}
		}
		return false
	case []any:
		for _, elem := range val {
			if hasAnyUnknownValue(elem) {
				return true
			}
		}
		return false
	default:
		return false
	}
}

func extractTFAWSRole(
	loc string,
	rec plannedRecord,
	configByAddr map[string]tfConfigResource,
	attachments map[string][]string,
	inlineDocs map[string][]string,
) (domain.CloudIdentity, bool) {
	roleName := firstNonEmpty(strVal(rec.values, "name"), strVal(rec.values, "name_prefix"), rec.name)
	roleARN := firstNonEmpty(strVal(rec.values, "arn"), fmt.Sprintf("aws:tf/%s (%s)", rec.address, roleName))

	if hasUnknownInKey(rec.unknown, "assume_role_policy") {
		if isConfirmedNonOIDCAWSRole(rec.address, configByAddr) {
			return domain.CloudIdentity{}, false
		}
		return domain.CloudIdentity{
			Provider:         domain.ProviderAWS,
			ID:               roleARN,
			Name:             roleName,
			Kind:             "terraform-aws-iam-role",
			SourceLocation:   loc,
			UnverifiedReason: fmt.Sprintf("Terraform resource %s has an uncomputed (after_unknown) assume_role_policy at plan time", rec.address),
		}, true
	}

	policyDoc := strings.TrimSpace(strVal(rec.values, "assume_role_policy"))
	if policyDoc == "" {
		return domain.CloudIdentity{}, false
	}

	var polARNs []string
	polARNs = appendUniqueAll(polARNs, strSliceVal(rec.values, "managed_policy_arns"))
	polARNs = appendUniqueAll(polARNs, attachments[roleName])
	polARNs = appendUniqueAll(polARNs, attachments[rec.address])

	var inlines []string
	inlines = append(inlines, inlineDocs[roleName]...)
	inlines = append(inlines, inlineDocs[rec.address]...)
	if rawInline, ok := rec.values["inline_policy"].([]any); ok {
		for _, item := range rawInline {
			if m, ok := item.(map[string]any); ok {
				if p := strings.TrimSpace(strVal(m, "policy")); p != "" {
					inlines = append(inlines, p)
				}
			}
		}
	}

	trust := &domain.AWSRoleTrust{
		RoleARN:                  roleARN,
		AssumeRolePolicyDocument: json.RawMessage(policyDoc),
		AttachedPolicyARNs:       polARNs,
	}
	rules, err := awspolicy.Compile(trust)
	if err != nil || len(rules) == 0 {
		return domain.CloudIdentity{}, false
	}

	return domain.CloudIdentity{
		Provider:       domain.ProviderAWS,
		ID:             roleARN,
		Name:           roleName,
		Kind:           "terraform-aws-iam-role",
		Privilege:      classifyAWSRolePrivilege(polARNs, inlines),
		SourceLocation: loc,
		AWS:            trust,
	}, true
}

// isConfirmedNonOIDCAWSRole checks Terraform's configuration block (when present)
// to avoid false-positive `unverified` findings on pure AWS service roles (e.g. EC2/Lambda)
// whose assume_role_policy interpolates an unknown resource ARN.
func isConfirmedNonOIDCAWSRole(addr string, configByAddr map[string]tfConfigResource) bool {
	cfg, ok := configByAddr[addr]
	if !ok {
		return false
	}
	expr, hasExpr := cfg.Expressions["assume_role_policy"]
	if !hasExpr || len(expr.References) == 0 {
		return false
	}
	modPrefix := ""
	if idx := strings.LastIndex(addr, "aws_iam_role."); idx > 0 {
		modPrefix = strings.TrimSuffix(addr[:idx], ".")
	}
	for _, ref := range expr.References {
		lower := strings.ToLower(ref)
		if strings.Contains(lower, "openid_connect") || strings.Contains(lower, "oidc") || strings.Contains(lower, "github") {
			return false
		}
		if strings.HasPrefix(ref, "data.aws_iam_policy_document.") {
			parts := strings.Split(ref, ".")
			if len(parts) >= 3 {
				dataAddr := "data.aws_iam_policy_document." + parts[2]
				if modPrefix != "" {
					dataAddr = modPrefix + "." + dataAddr
				}
				if dataCfg, found := configByAddr[dataAddr]; found {
					rawBytes, _ := json.Marshal(dataCfg.Expressions)
					lowerData := strings.ToLower(string(rawBytes))
					if strings.Contains(lowerData, "federated") ||
						strings.Contains(lowerData, "webidentity") ||
						strings.Contains(lowerData, "openid_connect") ||
						strings.Contains(lowerData, "githubusercontent") {
						return false
					}
					if strings.Contains(lowerData, ".amazonaws.com") {
						return true
					}
				}
			}
		}
	}
	return false
}

func classifyAWSRolePrivilege(arns []string, inlinePolicies []string) domain.PrivilegeTier {
	tier := classifyManagedPolicyARNs(arns)
	for _, doc := range inlinePolicies {
		inTier := awsprovider.ClassifyInlinePolicyJSON(doc)
		if tier == domain.PrivilegeUnknown {
			tier = inTier
		} else {
			switch {
			case inTier == domain.PrivilegeAdmin:
				tier = domain.PrivilegeAdmin
			case inTier == domain.PrivilegeMutating && tier != domain.PrivilegeAdmin:
				tier = domain.PrivilegeMutating
			}
		}
	}
	return tier
}

func classifyManagedPolicyARNs(arns []string) domain.PrivilegeTier {
	if len(arns) == 0 {
		return domain.PrivilegeUnknown
	}
	tier := domain.PrivilegeReadOnly
	for _, arn := range arns {
		lower := strings.ToLower(arn)
		switch {
		case strings.HasSuffix(lower, "/administratoraccess") || strings.Contains(lower, "iamfullaccess"):
			tier = domain.PrivilegeAdmin
		case strings.Contains(lower, "poweruser") || strings.Contains(lower, "fullaccess") ||
			strings.Contains(lower, "admin") || strings.Contains(lower, "write") || strings.Contains(lower, "deploy"):
			if tier != domain.PrivilegeAdmin {
				tier = domain.PrivilegeMutating
			}
		case strings.Contains(lower, "readonly") || strings.Contains(lower, "viewonly") || strings.Contains(lower, "securityaudit"):
		default:
			if tier == domain.PrivilegeReadOnly {
				tier = domain.PrivilegeUnknown
			}
		}
	}
	return tier
}

func extractTFAzureClassicFIC(loc string, rec plannedRecord) (domain.CloudIdentity, bool) {
	dispName := firstNonEmpty(strVal(rec.values, "display_name"), rec.name)
	appID := firstNonEmpty(strVal(rec.values, "application_id"), strVal(rec.values, "application_object_id"))
	idLabel := fmt.Sprintf("azure:tf/%s", rec.address)

	if hasUnknownInKey(rec.unknown, "subject") || hasUnknownInKey(rec.unknown, "issuer") || hasUnknownInKey(rec.unknown, "audiences") {
		return domain.CloudIdentity{
			Provider:         domain.ProviderAzure,
			ID:               idLabel,
			Name:             dispName,
			Kind:             "terraform-azuread-fic",
			SourceLocation:   loc,
			UnverifiedReason: fmt.Sprintf("Terraform resource %s has uncomputed (after_unknown) OIDC subject/issuer attributes at plan time", rec.address),
		}, true
	}

	issuer := strVal(rec.values, "issuer")
	subj := strVal(rec.values, "subject")
	auds := strSliceVal(rec.values, "audiences")
	if len(auds) == 0 {
		auds = []string{azurepolicy.DefaultAzureAudience}
	}

	spec := &domain.AzureTrustSpec{
		ApplicationID: appID,
		Credentials: []domain.AzureFederatedCredential{
			{
				Name:      dispName,
				Issuer:    issuer,
				Subject:   &subj,
				Audiences: auds,
			},
		},
	}
	rules, err := azurepolicy.Compile(spec)
	if err != nil || len(rules) == 0 {
		return domain.CloudIdentity{}, false
	}
	return domain.CloudIdentity{
		Provider:       domain.ProviderAzure,
		ID:             idLabel,
		Name:           dispName,
		Kind:           "terraform-azuread-fic",
		SourceLocation: loc,
		Azure:          spec,
	}, true
}

func extractTFAzureFlexibleFIC(loc string, rec plannedRecord) (domain.CloudIdentity, bool) {
	dispName := firstNonEmpty(strVal(rec.values, "display_name"), rec.name)
	appID := strVal(rec.values, "application_id")
	idLabel := fmt.Sprintf("azure:tf/%s", rec.address)

	if hasUnknownInKey(rec.unknown, "claims_matching_expression") || hasUnknownInKey(rec.unknown, "issuer") || hasUnknownInKey(rec.unknown, "audiences") {
		return domain.CloudIdentity{
			Provider:         domain.ProviderAzure,
			ID:               idLabel,
			Name:             dispName,
			Kind:             "terraform-azuread-flexible-fic",
			SourceLocation:   loc,
			UnverifiedReason: fmt.Sprintf("Terraform resource %s has uncomputed (after_unknown) claims_matching_expression/issuer at plan time", rec.address),
		}, true
	}

	issuer := strVal(rec.values, "issuer")
	expr := strVal(rec.values, "claims_matching_expression")
	auds := strSliceVal(rec.values, "audiences")
	if len(auds) == 0 {
		auds = []string{azurepolicy.DefaultAzureAudience}
	}

	spec := &domain.AzureTrustSpec{
		ApplicationID: appID,
		Credentials: []domain.AzureFederatedCredential{
			{
				Name:      dispName,
				Issuer:    issuer,
				Audiences: auds,
				ClaimsMatchingExpression: &domain.AzureClaimsMatchingExprSpec{
					Value:           expr,
					LanguageVersion: 1,
				},
			},
		},
	}
	rules, err := azurepolicy.Compile(spec)
	if err != nil || len(rules) == 0 {
		return domain.CloudIdentity{}, false
	}
	return domain.CloudIdentity{
		Provider:       domain.ProviderAzure,
		ID:             idLabel,
		Name:           dispName,
		Kind:           "terraform-azuread-flexible-fic",
		SourceLocation: loc,
		Azure:          spec,
	}, true
}

func extractTFAzureRMFIC(loc string, rec plannedRecord) (domain.CloudIdentity, bool) {
	name := firstNonEmpty(strVal(rec.values, "name"), rec.name)
	parentID := strVal(rec.values, "parent_id")
	idLabel := fmt.Sprintf("azure:tf/%s", rec.address)

	if hasUnknownInKey(rec.unknown, "subject") || hasUnknownInKey(rec.unknown, "issuer") ||
		hasUnknownInKey(rec.unknown, "claims_matching_expression") || hasUnknownInKey(rec.unknown, "audience") {
		return domain.CloudIdentity{
			Provider:         domain.ProviderAzure,
			ID:               idLabel,
			Name:             name,
			Kind:             "terraform-azurerm-uami-fic",
			SourceLocation:   loc,
			UnverifiedReason: fmt.Sprintf("Terraform resource %s has uncomputed (after_unknown) OIDC attributes at plan time", rec.address),
		}, true
	}

	issuer := strVal(rec.values, "issuer")
	subj := strVal(rec.values, "subject")
	expr := strVal(rec.values, "claims_matching_expression")
	auds := strSliceVal(rec.values, "audience")
	if len(auds) == 0 {
		auds = strSliceVal(rec.values, "audiences")
	}
	if len(auds) == 0 {
		auds = []string{azurepolicy.DefaultAzureAudience}
	}

	cred := domain.AzureFederatedCredential{
		Name:      name,
		Issuer:    issuer,
		Audiences: auds,
	}
	if subj != "" {
		cred.Subject = &subj
	}
	if expr != "" {
		cred.ClaimsMatchingExpression = &domain.AzureClaimsMatchingExprSpec{
			Value:           expr,
			LanguageVersion: 1,
		}
	}

	spec := &domain.AzureTrustSpec{
		ResourceID:  parentID,
		Credentials: []domain.AzureFederatedCredential{cred},
	}
	rules, err := azurepolicy.Compile(spec)
	if err != nil || len(rules) == 0 {
		return domain.CloudIdentity{}, false
	}
	return domain.CloudIdentity{
		Provider:       domain.ProviderAzure,
		ID:             idLabel,
		Name:           name,
		Kind:           "terraform-azurerm-uami-fic",
		SourceLocation: loc,
		Azure:          spec,
	}, true
}

func extractTFAzAPIFIC(loc string, rec plannedRecord) (domain.CloudIdentity, bool) {
	azType := strings.ToLower(strVal(rec.values, "type"))
	if !strings.Contains(azType, "federatedidentitycredentials") {
		return domain.CloudIdentity{}, false
	}
	name := firstNonEmpty(strVal(rec.values, "name"), rec.name)
	idLabel := fmt.Sprintf("azure:tf/%s", rec.address)

	// Recursive unknown check catches both string jsonencode bodies (`body: true`)
	// and azapi v2 HCL object bodies (`body: {"properties": {"subject": true}}`)!
	if hasUnknownInKey(rec.unknown, "body") {
		return domain.CloudIdentity{
			Provider:         domain.ProviderAzure,
			ID:               idLabel,
			Name:             name,
			Kind:             "terraform-azapi-fic",
			SourceLocation:   loc,
			UnverifiedReason: fmt.Sprintf("Terraform %s %s has uncomputed (after_unknown) body attributes at plan time", rec.resType, rec.address),
		}, true
	}

	rawBody, ok := rec.values["body"]
	if !ok || rawBody == nil {
		return domain.CloudIdentity{}, false
	}
	var bodyBytes []byte
	switch b := rawBody.(type) {
	case string:
		bodyBytes = []byte(b)
	default:
		var err error
		bodyBytes, err = json.Marshal(b)
		if err != nil {
			return domain.CloudIdentity{}, false
		}
	}

	var parsed flexibleAzureJSON
	if err := json.Unmarshal(bodyBytes, &parsed); err != nil {
		return domain.CloudIdentity{}, false
	}
	parsed.Name = firstNonEmpty(parsed.Name, name)
	spec := &domain.AzureTrustSpec{
		ResourceID:  strVal(rec.values, "parent_id"),
		Credentials: []domain.AzureFederatedCredential{parsed.toDomain(0)},
	}
	rules, err := azurepolicy.Compile(spec)
	if err != nil || len(rules) == 0 {
		return domain.CloudIdentity{}, false
	}
	return domain.CloudIdentity{
		Provider:       domain.ProviderAzure,
		ID:             idLabel,
		Name:           name,
		Kind:           "terraform-azapi-fic",
		SourceLocation: loc,
		Azure:          spec,
	}, true
}

func extractTFGCPProvider(
	loc string,
	rec plannedRecord,
	poolBindings map[string][]domain.GCPIAMBinding,
	hasUnknownWIFBinding bool,
) (domain.CloudIdentity, string, bool) {
	provID := firstNonEmpty(strVal(rec.values, "workload_identity_pool_provider_id"), rec.name)
	rawPoolID := strVal(rec.values, "workload_identity_pool_id")
	poolKey := normalizePoolID(rawPoolID)
	projID := firstNonEmpty(strVal(rec.values, "project"), "tf-project")
	idLabel := fmt.Sprintf("gcp:tf/%s", rec.address)

	if hasUnknownInKey(rec.unknown, "attribute_condition") ||
		hasUnknownInKey(rec.unknown, "attribute_mapping") ||
		hasUnknownInKey(rec.unknown, "oidc") ||
		hasUnknownInKey(rec.unknown, "workload_identity_pool_id") {
		return domain.CloudIdentity{
			Provider:         domain.ProviderGCP,
			ID:               idLabel,
			Name:             provID,
			AccountScope:     projID,
			Kind:             "terraform-gcp-wif-provider",
			SourceLocation:   loc,
			UnverifiedReason: fmt.Sprintf("Terraform resource %s has uncomputed (after_unknown) OIDC/CEL attributes at plan time", rec.address),
		}, poolKey, true
	}

	issuer, allowedAuds := extractTFGCPOIDCBlock(rec.values["oidc"])
	if issuer == "" {
		return domain.CloudIdentity{}, "", false
	}

	bindings := poolBindings[poolKey]
	if len(bindings) == 0 && hasUnknownWIFBinding {
		// A WIF IAM binding in this same plan has an uncomputed `member` (e.g. waiting
		// on `google_iam_workload_identity_pool.name` project number at first apply).
		// Fail closed to `unverified` rather than evaluating the provider as an unbound `Member: "*"`!
		normIss := strings.TrimRight(strings.TrimSpace(issuer), "/")
		if !strings.EqualFold(normIss, domain.GitHubActionsIssuer) {
			return domain.CloudIdentity{}, "", false
		}
		return domain.CloudIdentity{
			Provider:         domain.ProviderGCP,
			ID:               idLabel,
			Name:             provID,
			AccountScope:     projID,
			Kind:             "terraform-gcp-wif-provider",
			SourceLocation:   loc,
			UnverifiedReason: fmt.Sprintf("Terraform resource %s is paired with an uncomputed (after_unknown) WIF IAM member binding at plan time", rec.address),
		}, poolKey, true
	}

	attrMap := strMapVal(rec.values, "attribute_mapping")
	cond := strVal(rec.values, "attribute_condition")
	disabled, _ := rec.values["disabled"].(bool)

	spec := &domain.GCPWorkloadTrust{
		ProjectID:    projID,
		PoolID:       poolKey,
		ProviderID:   provID,
		Disabled:     disabled,
		IssuerURI:    issuer,
		AllowedAuds:  allowedAuds,
		AttributeMap: attrMap,
		Condition:    cond,
		Bindings:     bindings,
	}

	rules, err := gcppolicy.Compile(spec)
	if err != nil || len(rules) == 0 {
		return domain.CloudIdentity{}, "", false
	}
	return domain.CloudIdentity{
		Provider:       domain.ProviderGCP,
		ID:             idLabel,
		Name:           provID,
		AccountScope:   projID,
		Kind:           "terraform-gcp-wif-provider",
		SourceLocation: loc,
		GCP:            spec,
	}, poolKey, true
}

func normalizePoolID(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if idx := strings.LastIndexByte(trimmed, '/'); idx != -1 {
		return trimmed[idx+1:]
	}
	return trimmed
}

func extractTFGCPOIDCBlock(raw any) (string, []string) {
	arr, ok := raw.([]any)
	if !ok || len(arr) == 0 {
		if m, okMap := raw.(map[string]any); okMap {
			return strVal(m, "issuer_uri"), strSliceVal(m, "allowed_audiences")
		}
		return "", nil
	}
	first, ok := arr[0].(map[string]any)
	if !ok {
		return "", nil
	}
	return strVal(first, "issuer_uri"), strSliceVal(first, "allowed_audiences")
}

func extractTFGCPIAMCondition(vals map[string]any) string {
	arr, ok := vals["condition"].([]any)
	if !ok || len(arr) == 0 {
		return ""
	}
	if m, ok := arr[0].(map[string]any); ok {
		return strVal(m, "expression")
	}
	return ""
}

func recordGCPMemberBinding(dst map[string][]domain.GCPIAMBinding, role, member, cond string) string {
	const marker = "/workloadIdentityPools/"
	idx := strings.Index(member, marker)
	if idx == -1 {
		return ""
	}
	rest := member[idx+len(marker):]
	slash := strings.IndexByte(rest, '/')
	if slash == -1 {
		return ""
	}
	poolID := rest[:slash]
	dst[poolID] = append(dst[poolID], domain.GCPIAMBinding{
		Role:      role,
		Member:    member,
		Condition: cond,
	})
	return poolID
}

func appendUniqueStr(dst []string, val string) []string {
	if val != "" && !slices.Contains(dst, val) {
		return append(dst, val)
	}
	return dst
}

func appendUniqueAll(dst []string, vals []string) []string {
	for _, v := range vals {
		dst = appendUniqueStr(dst, v)
	}
	return dst
}

func strVal(m map[string]any, key string) string {
	if m == nil {
		return ""
	}
	v, ok := m[key]
	if !ok || v == nil {
		return ""
	}
	s, _ := v.(string)
	return s
}

func strSliceVal(m map[string]any, key string) []string {
	if m == nil {
		return nil
	}
	raw, ok := m[key]
	if !ok || raw == nil {
		return nil
	}
	switch v := raw.(type) {
	case []string:
		return slices.Clone(v)
	case []any:
		out := make([]string, 0, len(v))
		for _, item := range v {
			if s, ok := item.(string); ok {
				out = append(out, s)
			}
		}
		return out
	default:
		return nil
	}
}

func strMapVal(m map[string]any, key string) map[string]string {
	if m == nil {
		return nil
	}
	raw, ok := m[key]
	if !ok || raw == nil {
		return nil
	}
	mp, ok := raw.(map[string]any)
	if !ok {
		return nil
	}
	out := make(map[string]string, len(mp))
	for k, v := range mp {
		if s, ok := v.(string); ok {
			out[k] = s
		}
	}
	return out
}
