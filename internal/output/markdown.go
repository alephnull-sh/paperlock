package output

import (
	"bytes"
	"fmt"
	"strings"

	"github.com/alephnull-sh/paperlock/internal/domain"
)

// RenderMarkdownSummary formats a concise GitHub Actions `$GITHUB_STEP_SUMMARY`
// Markdown report for pull request reviews.
func RenderMarkdownSummary(rep *domain.Report) []byte {
	var b bytes.Buffer
	if rep == nil {
		return nil
	}

	statusIcon := "✅"
	headline := "All evaluated cloud OIDC gates hold"
	switch rep.ExitCode {
	case 1:
		statusIcon = "🚨"
		headline = fmt.Sprintf("%d gated cloud OIDC finding(s)", rep.Summary.GatedFindingsCount)
	case 2:
		statusIcon = "⚠️"
		headline = fmt.Sprintf("Incomplete governance visibility (%d unverified)", rep.Summary.UnverifiedCount)
	}

	fmt.Fprintf(&b, "## %s `paperlock` · %s\n\n", statusIcon, headline)
	s := rep.Summary
	fmt.Fprintf(&b, "| Metric | Count |\n|---|---:|\n")
	fmt.Fprintf(&b, "| Total Federated Identities | %d |\n", s.TotalIdentities)
	fmt.Fprintf(&b, "| Paper Locks (Broken Gates) | %d |\n", s.PaperLockCount)
	fmt.Fprintf(&b, "| Foreign / Rogue Trusts | %d |\n", s.ForeignTrustCount)
	fmt.Fprintf(&b, "| Exposed Broad Trusts | %d |\n", s.ExposedBroadCount)
	fmt.Fprintf(&b, "| Benign Broad Trusts (Non-Gated) | %d |\n", s.BenignBroadCount)
	fmt.Fprintf(&b, "| Unverified | %d |\n", s.UnverifiedCount)
	fmt.Fprintf(&b, "| Verified Gates | %d |\n\n", s.VerifiedIdentities)

	hasFindings := false
	for _, res := range rep.Results {
		for _, f := range res.Findings {
			if f.Class == domain.ClassVerified {
				continue
			}
			if !hasFindings {
				hasFindings = true
				fmt.Fprintf(&b, "### Findings\n\n")
				fmt.Fprintf(&b, "| Severity | Class | Tier | Cloud Identity | Target | Summary |\n|---|---|---|---|---|---|\n")
			}
			target := f.TargetRepo
			if f.TargetScope != "" && f.TargetScope != f.TargetRepo {
				if target != "" {
					target = fmt.Sprintf("%s (`%s`)", target, f.TargetScope)
				} else {
					target = "`" + f.TargetScope + "`"
				}
			}
			fmt.Fprintf(&b, "| `%s` | `%s` | `%s` | `%s` | %s | %s |\n",
				f.Severity, f.Class, f.Tier, escapePipe(f.IdentityID), escapePipe(target), escapePipe(f.Summary))
		}
	}
	return b.Bytes()
}

func escapePipe(s string) string {
	s = strings.ReplaceAll(s, "|", "\\|")
	s = strings.ReplaceAll(s, "\n", " ")
	return s
}
