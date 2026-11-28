package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/alephnull-sh/paperlock/internal/domain"
	"github.com/alephnull-sh/paperlock/internal/output"
	"github.com/alephnull-sh/paperlock/internal/resolver"
	"github.com/alephnull-sh/paperlock/internal/secureio"
	"github.com/spf13/cobra"
)

// Version is stamped at build time via -ldflags.
var Version = "dev"

// ExitError carries a deterministic non-zero process exit code without printing
// duplicate Cobra usage banners.
type ExitError struct {
	Code int
}

func (e *ExitError) Error() string {
	return fmt.Sprintf("exit code %d", e.Code)
}

// NewRootCmd constructs the Cobra command tree for `paperlock`.
func NewRootCmd(stdout, stderr io.Writer) *cobra.Command {
	root := &cobra.Command{
		Use:           "paperlock",
		Short:         "Verify whether the GitHub governance behind cloud OIDC trust policies holds",
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	root.SetOut(stdout)
	root.SetErr(stderr)

	root.AddCommand(
		newVersionCmd(stdout),
		newScanCmd(stdout),
	)
	return root
}

func newVersionCmd(stdout io.Writer) *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print the paperlock version",
		Run: func(cmd *cobra.Command, args []string) {
			_, _ = fmt.Fprintf(stdout, "paperlock %s\n", Version)
		},
	}
}

type scanFlags struct {
	cloudBundle      string
	githubBundle     string
	expectedOrgs     []string
	failOnBroadTrust bool
	format           string
	jsonOut          string
}

func newScanCmd(stdout io.Writer) *cobra.Command {
	var f scanFlags
	cmd := &cobra.Command{
		Use:   "scan",
		Short: "Evaluate cloud OIDC trust policies against GitHub control-plane governance",
		RunE: func(cmd *cobra.Command, args []string) error {
			return runScan(stdout, f)
		},
	}

	cmd.Flags().StringVar(&f.cloudBundle, "cloud-bundle", "", "Path to decoupled cloud trust bundle JSON (paperlock.cloud-bundle.v1)")
	cmd.Flags().StringVar(&f.githubBundle, "github-bundle", "", "Path to decoupled GitHub governance bundle JSON (paperlock.vcs-bundle.v1)")
	cmd.Flags().StringSliceVar(&f.expectedOrgs, "expected-org", nil, "Trusted GitHub organization login(s); external orgs trigger foreign-trust")
	cmd.Flags().BoolVar(&f.failOnBroadTrust, "fail-on-broad-trust", false, "Fail CI gate (exit 1) on intentionally wide branch/repo wildcards")
	cmd.Flags().StringVar(&f.format, "format", "terminal", "Stdout output format: terminal or json")
	cmd.Flags().StringVar(&f.jsonOut, "json-out", "", "Optional file path to write paperlock.report.v1 JSON (0600 permissions)")
	return cmd
}

func runScan(stdout io.Writer, f scanFlags) error {
	if f.cloudBundle == "" || f.githubBundle == "" {
		return errors.New("milestone 1 requires --cloud-bundle and --github-bundle (live API collectors land in milestone 2)")
	}
	if f.format != "terminal" && f.format != "json" {
		return fmt.Errorf("unsupported --format %q (expected terminal or json)", f.format)
	}

	rawCloud, err := os.ReadFile(f.cloudBundle)
	if err != nil {
		return fmt.Errorf("read cloud bundle: %w", err)
	}
	var cb domain.CloudBundle
	if err := json.Unmarshal(rawCloud, &cb); err != nil {
		return fmt.Errorf("decode cloud bundle %s: %w", f.cloudBundle, err)
	}

	rawGH, err := os.ReadFile(f.githubBundle)
	if err != nil {
		return fmt.Errorf("read github bundle: %w", err)
	}
	var ghSnap domain.GitHubSnapshot
	if err := json.Unmarshal(rawGH, &ghSnap); err != nil {
		return fmt.Errorf("decode github bundle %s: %w", f.githubBundle, err)
	}

	rep, err := resolver.Evaluate(cb.Identities, ghSnap, resolver.Options{
		ExpectedOrgs:     f.expectedOrgs,
		FailOnBroadTrust: f.failOnBroadTrust,
	})
	if err != nil {
		return err
	}

	if f.jsonOut != "" {
		encoded, err := json.MarshalIndent(rep, "", "  ")
		if err != nil {
			return fmt.Errorf("encode report json: %w", err)
		}
		encoded = append(encoded, '\n')
		if err := secureio.WriteFileAtomic(f.jsonOut, encoded); err != nil {
			return err
		}
	}

	switch f.format {
	case "json":
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(rep); err != nil {
			return err
		}
	default:
		if err := output.RenderTerminal(stdout, rep); err != nil {
			return err
		}
	}

	if rep.ExitCode != 0 {
		return &ExitError{Code: rep.ExitCode}
	}
	return nil
}
