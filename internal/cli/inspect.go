package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"

	"github.com/alephnull-sh/paperlock/internal/domain"
	"github.com/spf13/cobra"
)

func newInspectCmd(stdout io.Writer) *cobra.Command {
	return &cobra.Command{
		Use:   "inspect [filter] <report.json>",
		Short: "Inspect detailed trust policies, token witnesses, and fixes in a saved report",
		Args:  cobra.RangeArgs(1, 2),
		RunE: func(cmd *cobra.Command, args []string) error {
			var filter, reportPath string
			if len(args) == 1 {
				reportPath = args[0]
			} else {
				filter = strings.ToLower(strings.TrimSpace(args[0]))
				reportPath = args[1]
			}
			return runInspect(stdout, filter, reportPath)
		},
	}
}

func runInspect(stdout io.Writer, filter, reportPath string) error {
	raw, err := os.ReadFile(reportPath)
	if err != nil {
		return fmt.Errorf("read report %s: %w", reportPath, err)
	}
	var rep domain.Report
	if err := json.Unmarshal(raw, &rep); err != nil {
		return fmt.Errorf("decode report %s: %w", reportPath, err)
	}

	matchedCount := 0
	for _, res := range rep.Results {
		if !matchesInspectFilter(res, filter) {
			continue
		}
		matchedCount++
		_, _ = fmt.Fprintf(stdout, "Identity:  %s\n", res.Identity.ID)
		_, _ = fmt.Fprintf(stdout, "Provider:  %s", res.Identity.Provider)
		if res.Identity.Kind != "" {
			_, _ = fmt.Fprintf(stdout, " (%s)", res.Identity.Kind)
		}
		if res.Identity.Privilege != "" {
			_, _ = fmt.Fprintf(stdout, " · privilege=%s", res.Identity.Privilege)
		}
		_, _ = fmt.Fprintln(stdout)
		if res.Identity.SourceLocation != "" {
			_, _ = fmt.Fprintf(stdout, "Source:    %s\n", res.Identity.SourceLocation)
		}
		_, _ = fmt.Fprintf(stdout, "Verdict:   %s (%s) · gated=%v\n", res.WorstClass, res.WorstTier, res.Gated)

		for idx, f := range res.Findings {
			_, _ = fmt.Fprintf(stdout, "\n  Finding #%d [%s] %s · defect=%s · rule=%s\n",
				idx+1, f.Severity, f.Class, f.Defect, f.RuleID)
			if f.TargetRepo != "" || f.TargetScope != "" {
				_, _ = fmt.Fprintf(stdout, "    Target:  %s (%s)\n", f.TargetRepo, f.TargetScope)
			}
			_, _ = fmt.Fprintf(stdout, "    Summary: %s\n", f.Summary)
			if f.Witness != nil {
				_, _ = fmt.Fprintf(stdout, "    Witness:\n")
				_, _ = fmt.Fprintf(stdout, "      persona: %s\n", f.Witness.Persona)
				_, _ = fmt.Fprintf(stdout, "      iss:     %s\n", f.Witness.Issuer)
				if f.Witness.Audience != "" {
					_, _ = fmt.Fprintf(stdout, "      aud:     %s\n", f.Witness.Audience)
				}
				_, _ = fmt.Fprintf(stdout, "      sub:     %s\n", f.Witness.Subject)
				if len(f.Witness.Claims) > 0 {
					keys := make([]string, 0, len(f.Witness.Claims))
					for k := range f.Witness.Claims {
						keys = append(keys, k)
					}
					slices.Sort(keys)
					for _, k := range keys {
						_, _ = fmt.Fprintf(stdout, "      %s: %s\n", k, f.Witness.Claims[k])
					}
				}
			}
			if f.Remediation != "" {
				_, _ = fmt.Fprintf(stdout, "    Fix:     %s\n", f.Remediation)
			}
		}
		_, _ = fmt.Fprintln(stdout, strings.Repeat("-", 72))
	}

	if matchedCount == 0 {
		if filter != "" {
			return fmt.Errorf("no identities in %s matched filter %q", reportPath, filter)
		}
		_, _ = fmt.Fprintf(stdout, "Report %s contains 0 federated identities.\n", reportPath)
	}
	return nil
}

func matchesInspectFilter(res domain.IdentityResult, filter string) bool {
	if filter == "" {
		return true
	}
	haystacks := []string{
		res.Identity.ID,
		res.Identity.Name,
		string(res.Identity.Provider),
		string(res.WorstClass),
		string(res.WorstTier),
		res.Identity.SourceLocation,
	}
	for _, f := range res.Findings {
		haystacks = append(haystacks,
			f.RuleID,
			string(f.Class),
			string(f.Tier),
			string(f.Defect),
			f.TargetRepo,
			f.TargetScope,
		)
	}
	for _, h := range haystacks {
		if strings.Contains(strings.ToLower(h), filter) {
			return true
		}
	}
	return false
}
