package output

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/alephnull-sh/paperlock/internal/domain"
)

func TestMarshalSARIF_DeterministicFingerprintsAndCanonicalRuleLevels(t *testing.T) {
	rep := &domain.Report{
		SchemaVersion: domain.ReportSchemaV1,
		GeneratedAt:   time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC),
		ExitCode:      1,
		Results: []domain.IdentityResult{
			{
				Identity:   domain.CloudIdentity{Provider: domain.ProviderAWS, ID: "arn:aws:iam::111122223333:role/plan"},
				WorstClass: domain.ClassBroadTrust,
				Findings: []domain.Finding{
					{
						IdentityID: "arn:aws:iam::111122223333:role/plan",
						Provider:   domain.ProviderAWS,
						RuleID:     "stmt-0",
						Class:      domain.ClassBroadTrust,
						Tier:       domain.TierSingleWriter,
						Severity:   domain.SeverityLow,
						Defect:     domain.DefectRepoBranchWildcard,
						Gated:      false,
						TargetRepo: "acme/infra",
						Summary:    "Read-only plan trust.",
					},
				},
			},
			{
				Identity:   domain.CloudIdentity{Provider: domain.ProviderAWS, ID: "arn:aws:iam::111122223333:role/admin"},
				WorstClass: domain.ClassBroadTrust,
				Gated:      true,
				Findings: []domain.Finding{
					{
						IdentityID:     "arn:aws:iam::111122223333:role/admin",
						Provider:       domain.ProviderAWS,
						RuleID:         "stmt-0",
						Class:          domain.ClassBroadTrust,
						Tier:           domain.TierSingleWriter,
						Severity:       domain.SeverityHigh,
						Defect:         domain.DefectRepoBranchWildcard,
						Gated:          true,
						TargetRepo:     "acme/infra",
						SourceLocation: "./tfplan.json#aws_iam_role.admin",
						Summary:        "Admin branch wildcard.",
					},
				},
			},
		},
	}

	raw, err := MarshalSARIF(rep, "v0.1.0")
	if err != nil {
		t.Fatalf("MarshalSARIF failed: %v", err)
	}
	var doc sarifLog
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("decode SARIF failed: %v", err)
	}
	run := doc.Runs[0]
	if len(run.Tool.Driver.Rules) != 1 || run.Tool.Driver.Rules[0].DefaultConfig.Level != "note" {
		t.Fatalf("unexpected canonical rule config: %+v", run.Tool.Driver.Rules)
	}
	if run.Results[0].Level != "note" || run.Results[1].Level != "error" {
		t.Fatalf("expected non-gated finding level=note and gated high finding level=error, got %+v", run.Results)
	}
	fp0 := run.Results[0].PartialFingerprints["paperlockFindingHash/v1"]
	fp1 := run.Results[1].PartialFingerprints["paperlockFindingHash/v1"]
	if fp0 == "" || fp1 == "" || fp0 == fp1 {
		t.Fatalf("expected distinct non-empty partialFingerprints, got %q vs %q", fp0, fp1)
	}
	if run.Results[1].Locations[0].PhysicalLocation.ArtifactLocation.URI != "tfplan.json" {
		t.Fatalf("unexpected physical location URI: %+v", run.Results[1].Locations[0])
	}
}

func TestRenderTerminalZeroIdentitiesAndMarkdownPipeEscape(t *testing.T) {
	emptyRep := &domain.Report{
		SchemaVersion: domain.ReportSchemaV1,
		GeneratedAt:   time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC),
		ExitCode:      0,
	}
	var buf bytes.Buffer
	if err := RenderTerminal(&buf, emptyRep); err != nil {
		t.Fatalf("RenderTerminal failed: %v", err)
	}
	if !strings.Contains(buf.String(), "0 federated GitHub OIDC identities discovered") {
		t.Fatalf("expected honest 0-identities banner, got:\n%s", buf.String())
	}

	mdRep := &domain.Report{
		ExitCode: 1,
		Summary:  domain.ReportSummary{TotalIdentities: 1, PaperLockCount: 1, GatedFindingsCount: 1},
		Results: []domain.IdentityResult{
			{
				Findings: []domain.Finding{
					{
						IdentityID: "aws:role|pipe",
						Class:      domain.ClassPaperLock,
						Tier:       domain.TierSingleWriter,
						Severity:   domain.SeverityCritical,
						TargetRepo: "acme/infra",
						Summary:    "Line 1 | Line 2",
					},
				},
			},
		},
	}
	md := string(RenderMarkdownSummary(mdRep))
	if !strings.Contains(md, `aws:role\|pipe`) || !strings.Contains(md, `Line 1 \| Line 2`) {
		t.Fatalf("expected Markdown table pipe escaping, got:\n%s", md)
	}
}
