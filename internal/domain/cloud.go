package domain

import (
	"encoding/json"
	"time"
)

type CloudProvider string

const (
	ProviderAWS   CloudProvider = "aws"
	ProviderAzure CloudProvider = "azure"
	ProviderGCP   CloudProvider = "gcp"
)

// PrivilegeTier captures optional read-only hints about what a federated cloud
// identity can do once assumed, used to contextualize broad-trust findings.
type PrivilegeTier string

const (
	PrivilegeUnknown  PrivilegeTier = "unknown"
	PrivilegeReadOnly PrivilegeTier = "readonly"
	PrivilegeMutating PrivilegeTier = "mutating"
	PrivilegeAdmin    PrivilegeTier = "admin"
)

const CloudBundleSchemaV1 = "paperlock.cloud-bundle.v1"

// CloudBundle is the versioned decoupled snapshot format produced by
// `paperlock collect cloud` and consumed by `paperlock scan --cloud-bundle`.
type CloudBundle struct {
	SchemaVersion string          `json:"schema_version"`
	CapturedAt    time.Time       `json:"captured_at"`
	Identities    []CloudIdentity `json:"identities"`
}

// CloudIdentity represents a single cloud workload identity (AWS IAM Role,
// Azure Entra Application or ARM User-Assigned Managed Identity, or GCP
// Service Account / IAM principal target) federated with an OIDC issuer.
type CloudIdentity struct {
	Provider         CloudProvider     `json:"provider"`
	ID               string            `json:"id"`
	Name             string            `json:"name"`
	AccountScope     string            `json:"account_scope,omitempty"`
	Kind             string            `json:"kind,omitempty"`
	Privilege        PrivilegeTier     `json:"privilege,omitempty"`
	SourceLocation   string            `json:"source_location,omitempty"`
	UnverifiedReason string            `json:"unverified_reason,omitempty"`
	AWS              *AWSRoleTrust     `json:"aws,omitempty"`
	Azure            *AzureTrustSpec   `json:"azure,omitempty"`
	GCP              *GCPWorkloadTrust `json:"gcp,omitempty"`
}

// AWSRoleTrust holds the raw IAM AssumeRolePolicyDocument and OIDC provider context.
type AWSRoleTrust struct {
	RoleARN                  string          `json:"role_arn"`
	AssumeRolePolicyDocument json.RawMessage `json:"assume_role_policy_document"`
	ProviderThumbprints      []string        `json:"provider_thumbprints,omitempty"`
	ProviderClientIDs        []string        `json:"provider_client_ids,omitempty"`
	AttachedPolicyARNs       []string        `json:"attached_policy_arns,omitempty"`
}

// AzureTrustSpec holds classic and flexible Federated Identity Credentials on
// an Entra App Registration or ARM User-Assigned Managed Identity.
type AzureTrustSpec struct {
	ApplicationID string                     `json:"application_id,omitempty"`
	ObjectID      string                     `json:"object_id,omitempty"`
	ResourceID    string                     `json:"resource_id,omitempty"`
	Credentials   []AzureFederatedCredential `json:"credentials"`
}

// AzureFederatedCredential models both classic exact-subject FICs and Flexible
// FICs (`claimsMatchingExpression`).
type AzureFederatedCredential struct {
	ID                       string                       `json:"id,omitempty"`
	Name                     string                       `json:"name"`
	Issuer                   string                       `json:"issuer"`
	Subject                  *string                      `json:"subject,omitempty"`
	Audiences                []string                     `json:"audiences"`
	ClaimsMatchingExpression *AzureClaimsMatchingExprSpec `json:"claims_matching_expression,omitempty"`
}

type AzureClaimsMatchingExprSpec struct {
	Value           string `json:"value"`
	LanguageVersion int    `json:"language_version"`
}

// GCPWorkloadTrust pairs a GCP Workload Identity Pool Provider with one or more
// IAM bindings (`principal://` or `principalSet://`) that grant access to the
// target Service Account or Project role.
type GCPWorkloadTrust struct {
	ProjectID     string            `json:"project_id"`
	ProjectNumber string            `json:"project_number,omitempty"`
	PoolID        string            `json:"pool_id"`
	ProviderID    string            `json:"provider_id"`
	Disabled      bool              `json:"disabled,omitempty"`
	IssuerURI     string            `json:"issuer_uri"`
	AllowedAuds   []string          `json:"allowed_audiences,omitempty"`
	AttributeMap  map[string]string `json:"attribute_mapping"`
	Condition     string            `json:"attribute_condition,omitempty"`
	Bindings      []GCPIAMBinding   `json:"bindings"`
}

type GCPIAMBinding struct {
	Role      string `json:"role"`
	Member    string `json:"member"`
	Condition string `json:"condition,omitempty"`
}
