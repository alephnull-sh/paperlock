package output

import (
	"fmt"
	"io"

	"github.com/alephnull-sh/paperlock/internal/domain"
)

// RenderCheckTerminal formats `paperlock check` preflight results for terminal display.
func RenderCheckTerminal(w io.Writer, rep *domain.CheckReport) error {
	if rep == nil {
		return nil
	}
	ts := rep.CheckedAt.UTC().Format("02 Jan 2006, 15:04 UTC")
	if _, err := fmt.Fprintf(w, "paperlock · preflight capability check · %s\n\n", ts); err != nil {
		return err
	}

	for _, p := range rep.Providers {
		idSuffix := ""
		if p.Identity != "" {
			idSuffix = " · " + p.Identity
		}
		_, _ = fmt.Fprintf(w, "  [%s] %s%s\n", p.Status, p.Provider, idSuffix)
		for _, s := range p.Surfaces {
			_, _ = fmt.Fprintf(w, "    %-42s %s (%s)\n", s.Surface, s.Status, s.Detail)
		}
		_, _ = fmt.Fprintln(w)
	}

	switch rep.ExitCode {
	case 0:
		_, _ = fmt.Fprintln(w, "Preflight: all probed control planes ready · exit 0")
	default:
		_, _ = fmt.Fprintln(w, "Preflight: one or more control planes degraded or unreachable · exit 2")
	}
	return nil
}
