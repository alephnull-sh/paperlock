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
// Raw HCL (.tf / .tfvars) inputs are rejected loudly with instructions to export
// a rendered Terraform plan JSON (`terraform show -json`).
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
			if isHCLFileName(p) {
				return nil, fmt.Errorf("candidate file %s is raw HCL; run 'terraform plan -out=tfplan && terraform show -json tfplan > tfplan.json' and pass tfplan.json to --candidate", p)
			}
			files = append(files, p)
			continue
		}
		var dirFiles []string
		sawHCL := false
		walkErr := filepath.WalkDir(p, func(cur string, d fs.DirEntry, wErr error) error {
			if wErr != nil {
				return wErr
			}
			if d.IsDir() {
				return nil
			}
			name := strings.ToLower(d.Name())
			if isHCLFileName(name) {
				sawHCL = true
				return nil
			}
			if strings.HasSuffix(name, ".json") {
				dirFiles = append(dirFiles, cur)
			}
			return nil
		})
		if walkErr != nil {
			return nil, fmt.Errorf("walk candidate directory %s: %w", p, walkErr)
		}
		if len(dirFiles) == 0 {
			if sawHCL {
				return nil, fmt.Errorf("candidate directory %s contains .tf HCL files and no rendered plan JSON; run 'terraform plan -out=tfplan && terraform show -json tfplan > tfplan.json' and pass tfplan.json to --candidate", p)
			}
			return nil, fmt.Errorf("candidate directory %s contains no JSON files", p)
		}
		slices.Sort(dirFiles)
		files = append(files, dirFiles...)
	}

	if len(files) == 0 {
		return nil, fmt.Errorf("no candidate JSON files provided")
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

func isHCLFileName(name string) bool {
	lower := strings.ToLower(name)
	return strings.HasSuffix(lower, ".tf") || strings.HasSuffix(lower, ".tfvars") || strings.HasSuffix(lower, ".hcl")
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
