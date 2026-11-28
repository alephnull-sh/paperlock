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
)

type tfPlanDoc struct {
	FormatVersion   string             `json:"format_version"`
	PlannedValues   *tfPlannedValues   `json:"planned_values"`
	ResourceChanges []tfResourceChange `json:"resource_changes"`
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

	// Pre-index AWS policy attachments and GCP IAM bindings across the entire plan.
	awsRoleAttachments := make(map[string][]string)
	gcpPoolBindings := make(map[string][]domain.GCPIAMBinding)

	for _, addr := range addrs {
		rec := recordsByAddr[addr]
		switch rec.resType {
		case "aws_iam_role_policy_attachment":
			roleName := strVal(rec.values, "role")
			polARN := strVal(rec.values, "policy_arn")
			if roleName != "" && polARN != "" {
				awsRoleAttachments[roleName] = append(awsRoleAttachments[roleName], polARN)
			}
		case "google_service_account_iam_member", "google_project_iam_member":
			role := strVal(rec.values, "role")
			member := strVal(rec.values, "member")
			cond := extractTFGCPIAMCondition(rec.values)
			recordGCPMemberBinding(gcpPoolBindings, role, member, cond)
		case "google_service_account_iam_binding", "google_project_iam_binding":
			role := strVal(rec.values, "role")
			cond := extractTFGCPIAMCondition(rec.values)
			for _, m := range strSliceVal(rec.values, "members") {
				recordGCPMemberBinding(gcpPoolBindings, role, m, cond)
			}
		case "google_service_account_iam_policy":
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
							recordGCPMemberBinding(gcpPoolBindings, b.Role, m, "")
						}
					}
				}
			}
		}
	}

	var out []domain.CloudIdentity

	for _, addr := range addrs {
		rec := recordsByAddr[addr]
		loc := fmt.Sprintf("%s#%s", source, rec.address)

		switch rec.resType {
		case "aws_iam_role":
			if id, ok := extractTFAWSRole(loc, rec, awsRoleAttachments); ok {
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
		case "azapi_resource":
			if id, ok := extractTFAzAPIFIC(loc, rec); ok {
				out = append(out, id)
			}
		case "google_iam_workload_identity_pool_provider":
			if id, ok := extractTFGCPProvider(loc, rec, gcpPoolBindings); ok {
				out = append(out, id)
			}
		}
	}

	return out, nil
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

func isUnknownField(unknown map[string]any, key string) bool {
	if unknown == nil {
		return false
	}
	v, ok := unknown[key]
	if !ok || v == nil {
		return false
	}
	if b, isBool := v.(bool); isBool {
		return b
	}
	return false
}

func extractTFAWSRole(loc string, rec plannedRecord, attachments map[string][]string) (domain.CloudIdentity, bool) {
	roleName := firstNonEmpty(strVal(rec.values, "name"), strVal(rec.values, "name_prefix"), rec.name)
	roleARN := firstNonEmpty(strVal(rec.values, "arn"), fmt.Sprintf("aws:tf/%s (%s)", rec.address, roleName))

	if isUnknownField(rec.unknown, "assume_role_policy") {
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
	if !strings.Contains(strings.ToLower(policyDoc), "assumerolewithwebidentity") &&
		!strings.Contains(strings.ToLower(policyDoc), "sts:*") {
		return domain.CloudIdentity{}, false
	}

	var polARNs []string
	polARNs = append(polARNs, strSliceVal(rec.values, "managed_policy_arns")...)
	polARNs = append(polARNs, attachments[roleName]...)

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
		Privilege:      classifyManagedPolicyARNs(polARNs),
		SourceLocation: loc,
		AWS:            trust,
	}, true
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
			strings.Contains(lower, "admin") || strings.Contains(lower, "write"):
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

	if isUnknownField(rec.unknown, "subject") || isUnknownField(rec.unknown, "issuer") {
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

	if isUnknownField(rec.unknown, "claims_matching_expression") || isUnknownField(rec.unknown, "issuer") {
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

	if isUnknownField(rec.unknown, "subject") || isUnknownField(rec.unknown, "issuer") || isUnknownField(rec.unknown, "claims_matching_expression") {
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

	if isUnknownField(rec.unknown, "body") {
		return domain.CloudIdentity{
			Provider:         domain.ProviderAzure,
			ID:               idLabel,
			Name:             name,
			Kind:             "terraform-azapi-fic",
			SourceLocation:   loc,
			UnverifiedReason: fmt.Sprintf("Terraform azapi_resource %s has an uncomputed (after_unknown) body at plan time", rec.address),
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

func extractTFGCPProvider(loc string, rec plannedRecord, poolBindings map[string][]domain.GCPIAMBinding) (domain.CloudIdentity, bool) {
	provID := firstNonEmpty(strVal(rec.values, "workload_identity_pool_provider_id"), rec.name)
	poolID := strVal(rec.values, "workload_identity_pool_id")
	projID := firstNonEmpty(strVal(rec.values, "project"), "tf-project")
	idLabel := fmt.Sprintf("gcp:tf/%s", rec.address)

	if isUnknownField(rec.unknown, "attribute_condition") || isUnknownField(rec.unknown, "attribute_mapping") {
		return domain.CloudIdentity{
			Provider:         domain.ProviderGCP,
			ID:               idLabel,
			Name:             provID,
			AccountScope:     projID,
			Kind:             "terraform-gcp-wif-provider",
			SourceLocation:   loc,
			UnverifiedReason: fmt.Sprintf("Terraform resource %s has uncomputed (after_unknown) attribute_mapping/attribute_condition at plan time", rec.address),
		}, true
	}

	issuer, allowedAuds := extractTFGCPOIDCBlock(rec.values["oidc"])
	if issuer == "" {
		return domain.CloudIdentity{}, false
	}

	attrMap := strMapVal(rec.values, "attribute_mapping")
	cond := strVal(rec.values, "attribute_condition")
	disabled, _ := rec.values["disabled"].(bool)

	bindings := poolBindings[poolID]
	spec := &domain.GCPWorkloadTrust{
		ProjectID:    projID,
		PoolID:       poolID,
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
		return domain.CloudIdentity{}, false
	}
	return domain.CloudIdentity{
		Provider:       domain.ProviderGCP,
		ID:             idLabel,
		Name:           provID,
		AccountScope:   projID,
		Kind:           "terraform-gcp-wif-provider",
		SourceLocation: loc,
		GCP:            spec,
	}, true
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

func recordGCPMemberBinding(dst map[string][]domain.GCPIAMBinding, role, member, cond string) {
	const marker = "/workloadIdentityPools/"
	idx := strings.Index(member, marker)
	if idx == -1 {
		return
	}
	rest := member[idx+len(marker):]
	slash := strings.IndexByte(rest, '/')
	if slash == -1 {
		return
	}
	poolID := rest[:slash]
	dst[poolID] = append(dst[poolID], domain.GCPIAMBinding{
		Role:      role,
		Member:    member,
		Condition: cond,
	})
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
