package redact

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/alephnull-sh/paperlock/internal/domain"
)

func TestRedactReportStripsIdentifiersDeterministically(t *testing.T) {
	rep := &domain.Report{
		SchemaVersion: domain.ReportSchemaV1,
		ExitCode:      1,
		Results: []domain.IdentityResult{
			{
				Identity: domain.CloudIdentity{
					Provider:       domain.ProviderAWS,
					ID:             "arn:aws:iam::111122223333:role/secret-prod-deployer",
					Name:           "secret-prod-deployer",
					AccountScope:   "111122223333",
					SourceLocation: "infra/main.tfplan.json#module.sec.aws_iam_role.deployer",
					AWS: &domain.AWSRoleTrust{
						RoleARN: "arn:aws:iam::111122223333:role/secret-prod-deployer",
					},
				},
				WorstClass: domain.ClassPaperLock,
				WorstTier:  domain.TierSingleWriter,
				Gated:      true,
				Findings: []domain.Finding{
					{
						IdentityID:   "arn:aws:iam::111122223333:role/secret-prod-deployer",
						IdentityName: "secret-prod-deployer",
						Provider:     domain.ProviderAWS,
						RuleID:       "GitHubProdStatement",
						Class:        domain.ClassPaperLock,
						Tier:         domain.TierSingleWriter,
						Severity:     domain.SeverityCritical,
						Defect:       domain.DefectEmptyEnvironmentGate,
						Gated:        true,
						TargetRepo:   "stealthcorp/crown-jewels",
						TargetScope:  "environment:ultra-prod",
						Summary:      `Cloud policy trusts environment:ultra-prod on stealthcorp/crown-jewels in account 111122223333.`,
						Witness: &domain.TokenWitness{
							Persona: domain.TierSingleWriter,
							Issuer:  domain.GitHubActionsIssuer,
							Subject: "repo:stealthcorp/crown-jewels:environment:ultra-prod",
							Claims:  map[string]string{"repository": "stealthcorp/crown-jewels"},
						},
					},
				},
			},
		},
	}

	keyPath := filepath.Join(t.TempDir(), "redact.key")
	r1, err := LoadOrCreateKey(keyPath)
	if err != nil {
		t.Fatalf("LoadOrCreateKey create failed: %v", err)
	}
	r2, err := LoadOrCreateKey(keyPath)
	if err != nil {
		t.Fatalf("LoadOrCreateKey reload failed: %v", err)
	}

	out1 := r1.RedactReport(rep)
	out2 := r2.RedactReport(rep)

	b1, _ := json.Marshal(out1)
	b2, _ := json.Marshal(out2)
	if string(b1) != string(b2) {
		t.Fatalf("expected deterministic output with same key file")
	}

	serialized := string(b1)
	for _, secret := range []string{
		"111122223333",
		"secret-prod-deployer",
		"stealthcorp",
		"crown-jewels",
		"ultra-prod",
		"infra/main.tfplan.json",
	} {
		if strings.Contains(serialized, secret) {
			t.Fatalf("redacted JSON leaked sensitive identifier %q:\n%s", secret, serialized)
		}
	}

	if out1.Results[0].Findings[0].Class != domain.ClassPaperLock ||
		out1.Results[0].Findings[0].Defect != domain.DefectEmptyEnvironmentGate {
		t.Fatalf("expected semantic finding class and defect code preserved")
	}
}
