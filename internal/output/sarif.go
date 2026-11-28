package output

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/alephnull-sh/paperlock/internal/domain"
)

const sarifSchemaURI = "https://json.schemastore.org/sarif-2.1.0.json"

type sarifLog struct {
	Version string     `json:"version"`
	Schema  string     `json:"$schema"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	InformationURI string      `json:"informationUri"`
	Version        string      `json:"version"`
	Rules          []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID               string          `json:"id"`
	Name             string          `json:"name"`
	ShortDescription sarifText       `json:"shortDescription"`
	Help             *sarifText      `json:"help,omitempty"`
	DefaultConfig    sarifRuleConfig `json:"defaultConfiguration"`
}

type sarifRuleConfig struct {
	Level string `json:"level"`
}

type sarifText struct {
	Text string `json:"text"`
}

type sarifResult struct {
	RuleID     string          `json:"ruleId"`
	Level      string          `json:"level"`
	Message    sarifText       `json:"message"`
	Locations  []sarifLocation `json:"locations,omitempty"`
	Properties map[string]any  `json:"properties,omitempty"`
}

type sarifLocation struct {
	PhysicalLocation *sarifPhysicalLocation `json:"physicalLocation,omitempty"`
	LogicalLocations []sarifLogicalLocation `json:"logicalLocations,omitempty"`
}

type sarifPhysicalLocation struct {
	ArtifactLocation sarifArtifactLocation `json:"artifactLocation"`
	Region           *sarifRegion          `json:"region,omitempty"`
}

type sarifArtifactLocation struct {
	URI string `json:"uri"`
}

type sarifRegion struct {
	StartLine int `json:"startLine"`
}

type sarifLogicalLocation struct {
	Name               string `json:"name"`
	FullyQualifiedName string `json:"fullyQualifiedName,omitempty"`
	Kind               string `json:"kind,omitempty"`
}

// MarshalSARIF encodes a paperlock Report as a SARIF 2.1.0 document suitable
// for GitHub Code Scanning (`github/codeql-action/upload-sarif`).
func MarshalSARIF(rep *domain.Report, toolVersion string) ([]byte, error) {
	if toolVersion == "" {
		toolVersion = "dev"
	}
	log := sarifLog{
		Version: "2.1.0",
		Schema:  sarifSchemaURI,
		Runs: []sarifRun{
			{
				Tool: sarifTool{
					Driver: sarifDriver{
						Name:           "paperlock",
						InformationURI: "https://github.com/alephnull-sh/paperlock",
						Version:        toolVersion,
					},
				},
				Results: []sarifResult{},
			},
		},
	}
	if rep == nil {
		return json.MarshalIndent(log, "", "  ")
	}

	ruleSeen := make(map[string]bool)
	run := &log.Runs[0]

	for _, res := range rep.Results {
		for _, f := range res.Findings {
			if f.Class == domain.ClassVerified {
				continue
			}
			ruleID := "paperlock/" + string(f.Defect)
			level := sarifLevelForFinding(f)

			if !ruleSeen[ruleID] {
				ruleSeen[ruleID] = true
				r := sarifRule{
					ID:               ruleID,
					Name:             string(f.Defect),
					ShortDescription: sarifText{Text: fmt.Sprintf("OIDC cross-plane finding: %s (%s)", f.Defect, f.Class)},
					DefaultConfig:    sarifRuleConfig{Level: level},
				}
				if f.Remediation != "" {
					r.Help = &sarifText{Text: f.Remediation}
				}
				run.Tool.Driver.Rules = append(run.Tool.Driver.Rules, r)
			}

			msg := f.Summary
			if f.Witness != nil && f.Witness.Subject != "" {
				msg += fmt.Sprintf(" (Witness sub: `%s`)", f.Witness.Subject)
			}

			sr := sarifResult{
				RuleID:    ruleID,
				Level:     level,
				Message:   sarifText{Text: msg},
				Locations: []sarifLocation{buildSARIFLocation(f)},
				Properties: map[string]any{
					"provider":      f.Provider,
					"finding_class": f.Class,
					"tier":          f.Tier,
					"gated":         f.Gated,
					"identity_id":   f.IdentityID,
					"target_repo":   f.TargetRepo,
				},
			}
			run.Results = append(run.Results, sr)
		}
	}

	encoded, err := json.MarshalIndent(log, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("encode sarif 2.1.0: %w", err)
	}
	return append(encoded, '\n'), nil
}

func sarifLevelForFinding(f domain.Finding) string {
	if !f.Gated && f.Class == domain.ClassBroadTrust {
		return "note"
	}
	switch f.Severity {
	case domain.SeverityCritical, domain.SeverityHigh:
		return "error"
	case domain.SeverityMedium:
		return "warning"
	default:
		return "note"
	}
}

func buildSARIFLocation(f domain.Finding) sarifLocation {
	uri := "cloud-control-plane"
	logicalName := f.IdentityID

	if f.SourceLocation != "" {
		if hash := strings.IndexByte(f.SourceLocation, '#'); hash != -1 {
			uri = strings.TrimPrefix(f.SourceLocation[:hash], "./")
			logicalName = f.SourceLocation[hash+1:]
		} else {
			uri = strings.TrimPrefix(f.SourceLocation, "./")
		}
	}
	return sarifLocation{
		PhysicalLocation: &sarifPhysicalLocation{
			ArtifactLocation: sarifArtifactLocation{URI: uri},
			Region:           &sarifRegion{StartLine: 1},
		},
		LogicalLocations: []sarifLogicalLocation{
			{
				Name:               logicalName,
				FullyQualifiedName: f.IdentityID,
				Kind:               "cloud-identity",
			},
		},
	}
}
