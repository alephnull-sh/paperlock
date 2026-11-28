package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"os"

	"github.com/alephnull-sh/paperlock/internal/domain"
	"github.com/spf13/cobra"
)

type DiffRegression struct {
	Kind       string         `json:"kind"` // "new-gated-finding" or "gate-degraded"
	IdentityID string         `json:"identity_id"`
	Provider   string         `json:"provider"`
	Before     string         `json:"before,omitempty"`
	After      string         `json:"after"`
	Finding    domain.Finding `json:"finding"`
}

type DiffReport struct {
	SchemaVersion string           `json:"schema_version"`
	Regressions   []DiffRegression `json:"regressions"`
	ResolvedCount int              `json:"resolved_count"`
	ExitCode      int              `json:"exit_code"`
}

func newDiffCmd(stdout io.Writer) *cobra.Command {
	var format string
	cmd := &cobra.Command{
		Use:   "diff <baseline-report.json> <candidate-report.json>",
		Short: "Fail CI only when new gated OIDC findings or lock regressions appear",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runDiff(stdout, args[0], args[1], format)
		},
	}
	cmd.Flags().StringVar(&format, "format", "terminal", "Output format: terminal or json")
	return cmd
}

func runDiff(stdout io.Writer, oldPath, newPath, format string) error {
	if format != "terminal" && format != "json" {
		return fmt.Errorf("unsupported --format %q (expected terminal or json)", format)
	}
	oldRep, err := loadReportFile(oldPath)
	if err != nil {
		return fmt.Errorf("load baseline report: %w", err)
	}
	newRep, err := loadReportFile(newPath)
	if err != nil {
		return fmt.Errorf("load candidate report: %w", err)
	}

	diff := computeDiff(oldRep, newRep)

	switch format {
	case "json":
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(diff); err != nil {
			return err
		}
	default:
		renderDiffTerminal(stdout, diff)
	}

	if diff.ExitCode != 0 {
		return &ExitError{Code: diff.ExitCode}
	}
	return nil
}

func loadReportFile(path string) (*domain.Report, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var rep domain.Report
	if err := json.Unmarshal(raw, &rep); err != nil {
		return nil, err
	}
	return &rep, nil
}

type findingKey struct {
	identityID  string
	ruleID      string
	defect      domain.DefectCode
	targetRepo  string
	targetScope string
}

func keyFor(f domain.Finding) findingKey {
	return findingKey{
		identityID:  f.IdentityID,
		ruleID:      f.RuleID,
		defect:      f.Defect,
		targetRepo:  f.TargetRepo,
		targetScope: f.TargetScope,
	}
}

func computeDiff(oldRep, newRep *domain.Report) DiffReport {
	oldGated := make(map[findingKey]domain.Finding)
	oldIdentityClass := make(map[string]domain.FindingClass)

	for _, res := range oldRep.Results {
		oldIdentityClass[res.Identity.ID] = res.WorstClass
		for _, f := range res.Findings {
			if f.Gated {
				oldGated[keyFor(f)] = f
			}
		}
	}

	newGated := make(map[findingKey]bool)
	var regressions []DiffRegression

	for _, res := range newRep.Results {
		prevCls, existed := oldIdentityClass[res.Identity.ID]
		for _, f := range res.Findings {
			if !f.Gated {
				continue
			}
			k := keyFor(f)
			newGated[k] = true
			if _, wasPresent := oldGated[k]; !wasPresent {
				kind := "new-gated-finding"
				before := ""
				if existed && prevCls == domain.ClassVerified {
					kind = "gate-degraded"
					before = string(prevCls)
				}
				regressions = append(regressions, DiffRegression{
					Kind:       kind,
					IdentityID: res.Identity.ID,
					Provider:   string(res.Identity.Provider),
					Before:     before,
					After:      fmt.Sprintf("%s (%s)", f.Class, f.Defect),
					Finding:    f,
				})
			}
		}
	}

	resolved := 0
	for k := range oldGated {
		if !newGated[k] {
			resolved++
		}
	}

	exitCode := 0
	if len(regressions) > 0 {
		exitCode = 1
	}
	return DiffReport{
		SchemaVersion: "paperlock.diff.v1",
		Regressions:   regressions,
		ResolvedCount: resolved,
		ExitCode:      exitCode,
	}
}

func renderDiffTerminal(w io.Writer, d DiffReport) {
	if len(d.Regressions) == 0 {
		_, _ = fmt.Fprintf(w, "paperlock diff · 0 new trust regressions (%d resolved)\nPolicy: no regressions · exit 0\n", d.ResolvedCount)
		return
	}
	_, _ = fmt.Fprintf(w, "paperlock diff · %d new trust regression(s) (%d resolved)\n\n", len(d.Regressions), d.ResolvedCount)
	for _, reg := range d.Regressions {
		f := reg.Finding
		_, _ = fmt.Fprintf(w, "  [%s] %s · %s · %s\n", f.Severity, reg.Kind, reg.Provider, reg.IdentityID)
		_, _ = fmt.Fprintf(w, "    %s\n\n", f.Summary)
	}
	_, _ = fmt.Fprintf(w, "Policy: %d regression(s) · exit 1\n", len(d.Regressions))
}
