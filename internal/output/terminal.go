package output

import (
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/alephnull-sh/paperlock/internal/domain"
)

// RenderTerminal writes a concise human-readable cross-plane verification report.
func RenderTerminal(w io.Writer, rep *domain.Report) error {
	return RenderTerminalWithOptions(w, rep, false)
}

// RenderTerminalWithOptions writes a human-readable cross-plane verification report,
// optionally including verified identities and full witness claims when verbose is true.
func RenderTerminalWithOptions(w io.Writer, rep *domain.Report, verbose bool) error {
	if rep == nil {
		return nil
	}
	ts := rep.GeneratedAt.UTC().Format("02 Jan 2006, 15:04 UTC")
	if _, err := fmt.Fprintf(w, "paperlock · cross-plane oidc verification · %s\n\n", ts); err != nil {
		return err
	}

	switch {
	case rep.Summary.TotalIdentities == 0:
		_, _ = fmt.Fprintln(w, "0 federated GitHub OIDC identities discovered in input")
		_, _ = fmt.Fprintln(w)
	case rep.Summary.GatedFindingsCount > 0:
		_, _ = fmt.Fprintf(w, "%d gated finding(s) across %d federated identities\n\n",
			rep.Summary.GatedFindingsCount, rep.Summary.TotalIdentities)
	case rep.Summary.UnverifiedCount > 0:
		_, _ = fmt.Fprintf(w, "0 gated findings, %d identity gate(s) unverified\n\n", rep.Summary.UnverifiedCount)
	default:
		_, _ = fmt.Fprintf(w, "All %d federated identities enforce reviewed GitHub gates\n\n", rep.Summary.TotalIdentities)
	}

	for _, res := range rep.Results {
		if res.WorstClass == domain.ClassVerified && !verbose {
			continue
		}
		_, _ = fmt.Fprintf(w, "  %s · %s\n", res.Identity.Provider, res.Identity.ID)
		for _, f := range res.Findings {
			if f.Class == domain.ClassVerified && !verbose {
				continue
			}
			scope := f.TargetRepo
			if f.TargetScope != "" && f.TargetScope != f.TargetRepo {
				if scope != "" {
					scope = fmt.Sprintf("%s (%s)", scope, f.TargetScope)
				} else {
					scope = f.TargetScope
				}
			}
			gateTag := ""
			if !f.Gated && f.Class == domain.ClassBroadTrust {
				gateTag = " [non-gated]"
			}
			_, _ = fmt.Fprintf(w, "    [%s] %s (%s)%s · %s\n",
				f.Severity, f.Class, f.Tier, gateTag, scope)
			if strings.TrimSpace(f.SourceLocation) != "" {
				_, _ = fmt.Fprintf(w, "    Source: %s\n", f.SourceLocation)
			}
			_, _ = fmt.Fprintf(w, "    %s\n", f.Summary)
			if f.Witness != nil && f.Witness.Subject != "" {
				_, _ = fmt.Fprintf(w, "    Witness sub: %s\n", f.Witness.Subject)
				if verbose {
					if f.Witness.Audience != "" {
						_, _ = fmt.Fprintf(w, "    Witness aud: %s\n", f.Witness.Audience)
					}
					if len(f.Witness.Claims) > 0 {
						keys := make([]string, 0, len(f.Witness.Claims))
						for k := range f.Witness.Claims {
							keys = append(keys, k)
						}
						slices.Sort(keys)
						for _, k := range keys {
							_, _ = fmt.Fprintf(w, "    Witness %s: %s\n", k, f.Witness.Claims[k])
						}
					}
				}
			}
			if strings.TrimSpace(f.Remediation) != "" {
				_, _ = fmt.Fprintf(w, "    Fix: %s\n", f.Remediation)
			}
			_, _ = fmt.Fprintln(w)
		}
	}

	s := rep.Summary
	_, _ = fmt.Fprintf(w, "Evaluated %d federated identities · %d GitHub repos\n",
		s.TotalIdentities, s.ReferencedRepoCount)
	_, _ = fmt.Fprintf(w, "  Verdicts: %d verified, %d paper-lock, %d foreign-trust, %d exposed broad-trust, %d benign broad-trust, %d unverified\n",
		s.VerifiedIdentities, s.PaperLockCount, s.ForeignTrustCount, s.ExposedBroadCount, s.BenignBroadCount, s.UnverifiedCount)

	switch rep.ExitCode {
	case 0:
		if s.TotalIdentities == 0 {
			_, _ = fmt.Fprintln(w, "\nPolicy: 0 identities evaluated · exit 0")
		} else {
			_, _ = fmt.Fprintln(w, "\nPolicy: all evaluated locks hold · exit 0")
		}
	case 1:
		_, _ = fmt.Fprintf(w, "\nPolicy: %d gated finding(s) · exit 1\n", s.GatedFindingsCount)
	case 2:
		_, _ = fmt.Fprintln(w, "\nPolicy: incomplete governance visibility (unverified) · exit 2")
	}
	return nil
}
