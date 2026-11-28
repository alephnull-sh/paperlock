package candidate

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/alephnull-sh/paperlock/internal/domain"
)

const MaxCandidateFileBytes = 32 * 1024 * 1024

// LoadPaths loads candidate CloudIdentities from one or more files or directories.
// Supported JSON shapes:
//  1. Terraform / OpenTofu plan JSON (`terraform show -json tfplan`)
//  2. `paperlock.cloud-bundle.v1` JSON
//  3. Raw AWS IAM AssumeRolePolicyDocument JSON
//  4. Raw Azure Entra / ARM Federated Identity Credential JSON (classic or FFIC)
//  5. Raw GCP Workload Identity Pool Provider (+ optional bindings) JSON
func LoadPaths(paths []string) ([]domain.CloudIdentity, error) {
	var files []string
	for _, p := range paths {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		info, err := os.Stat(p)
		if err != nil {
			return nil, fmt.Errorf("stat candidate path %s: %w", p, err)
		}
		if !info.IsDir() {
			files = append(files, p)
			continue
		}
		var dirFiles []string
		walkErr := filepath.WalkDir(p, func(cur string, d fs.DirEntry, wErr error) error {
			if wErr != nil {
				return wErr
			}
			if d.IsDir() {
				return nil
			}
			if strings.HasSuffix(strings.ToLower(d.Name()), ".json") {
				dirFiles = append(dirFiles, cur)
			}
			return nil
		})
		if walkErr != nil {
			return nil, fmt.Errorf("walk candidate directory %s: %w", p, walkErr)
		}
		slices.Sort(dirFiles)
		files = append(files, dirFiles...)
	}

	var out []domain.CloudIdentity
	for _, f := range files {
		info, err := os.Stat(f)
		if err != nil {
			return nil, fmt.Errorf("stat candidate file %s: %w", f, err)
		}
		if info.Size() > MaxCandidateFileBytes {
			return nil, fmt.Errorf("candidate file %s (%d bytes) exceeds %d byte safety limit", f, info.Size(), MaxCandidateFileBytes)
		}
		raw, err := os.ReadFile(f)
		if err != nil {
			return nil, fmt.Errorf("read candidate file %s: %w", f, err)
		}
		ids, err := LoadBytes(f, raw)
		if err != nil {
			return nil, err
		}
		out = append(out, ids...)
	}
	return out, nil
}

// LoadBytes parses a single candidate JSON payload into CloudIdentities.
func LoadBytes(source string, raw []byte) ([]domain.CloudIdentity, error) {
	if len(raw) > MaxCandidateFileBytes {
		return nil, fmt.Errorf("candidate payload %s exceeds %d bytes", source, MaxCandidateFileBytes)
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, fmt.Errorf("candidate file %s is empty", source)
	}

	var probe map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &probe); err != nil {
		return nil, fmt.Errorf("decode candidate JSON %s: %w", source, err)
	}

	// 1. Terraform / OpenTofu plan JSON (`terraform show -json`)
	if hasKey(probe, "resource_changes") || hasKey(probe, "planned_values") {
		return parseTerraformPlan(source, trimmed)
	}

	// 2. paperlock.cloud-bundle.v1
	if hasKey(probe, "schema_version") && hasKey(probe, "identities") {
		var cb domain.CloudBundle
		if err := json.Unmarshal(trimmed, &cb); err != nil {
			return nil, fmt.Errorf("decode cloud bundle candidate %s: %w", source, err)
		}
		for i := range cb.Identities {
			if cb.Identities[i].SourceLocation == "" {
				cb.Identities[i].SourceLocation = source
			}
		}
		return cb.Identities, nil
	}

	// 3. Raw AWS IAM AssumeRolePolicyDocument JSON
	if hasKey(probe, "Statement") {
		return parseRawAWSPolicy(source, trimmed)
	}

	// 4. Raw GCP Workload Identity Pool Provider JSON
	if hasKey(probe, "oidc") || hasKey(probe, "issuerUri") || hasKey(probe, "issuer_uri") ||
		hasKey(probe, "attributeMapping") || hasKey(probe, "attribute_mapping") {
		return parseRawGCPWIF(source, trimmed)
	}

	// 5. Raw Azure Entra / ARM Federated Identity Credential JSON
	if hasKey(probe, "issuer") || hasKey(probe, "claimsMatchingExpression") ||
		hasKey(probe, "claims_matching_expression") || hasKey(probe, "properties") || hasKey(probe, "value") {
		return parseRawAzureFIC(source, trimmed)
	}

	return nil, fmt.Errorf("unrecognized candidate JSON format in %s (expected terraform plan JSON, AWS trust policy, Entra/ARM FIC, or GCP WIF provider JSON)", source)
}

func hasKey(m map[string]json.RawMessage, k string) bool {
	_, ok := m[k]
	return ok
}
