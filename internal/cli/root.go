package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/alephnull-sh/paperlock/internal/candidate"
	"github.com/alephnull-sh/paperlock/internal/domain"
	"github.com/alephnull-sh/paperlock/internal/output"
	githubprovider "github.com/alephnull-sh/paperlock/internal/providers/github"
	"github.com/alephnull-sh/paperlock/internal/redact"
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
		newSetupCmd(stdout),
		newCheckCmd(stdout),
		newCollectCmd(stdout, stderr),
		newScanCmd(stdout),
		newInspectCmd(stdout),
		newDiffCmd(stdout),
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
	cloud            cloudFlags
	cloudBundle      string
	candidates       []string
	githubBundle     string
	githubToken      string
	githubAPIURL     string
	expectedOrgs     []string
	failOnBroadTrust bool
	redactEnabled    bool
	redactKeyFile    string
	format           string
	jsonOut          string
	sarifOut         string
	htmlOut          string
	summaryOut       string
}

func newScanCmd(stdout io.Writer) *cobra.Command {
	var f scanFlags
	cmd := &cobra.Command{
		Use:   "scan",
		Short: "Evaluate live, bundled, or candidate (Terraform plan / JSON) OIDC trusts against GitHub governance",
		RunE: func(cmd *cobra.Command, args []string) error {
			return runScan(cmd, stdout, f)
		},
	}

	f.cloud.bind(cmd)
	cmd.Flags().StringVar(&f.cloudBundle, "cloud-bundle", "", "Path to decoupled cloud trust bundle JSON (paperlock.cloud-bundle.v1)")
	cmd.Flags().StringSliceVar(&f.candidates, "candidate", nil, "Candidate file or directory (terraform show -json plan or raw AWS/Azure/GCP policy JSON)")
	cmd.Flags().StringVar(&f.githubBundle, "github-bundle", "", "Path to decoupled GitHub governance bundle JSON (paperlock.vcs-bundle.v1)")
	cmd.Flags().StringVar(&f.githubToken, "github-token", "", "GitHub token override when querying live GitHub governance")
	cmd.Flags().StringVar(&f.githubAPIURL, "github-api-url", "", "GitHub REST API base URL (defaults to https://api.github.com)")
	cmd.Flags().StringSliceVar(&f.expectedOrgs, "expected-org", nil, "Trusted GitHub organization login(s); external orgs trigger foreign-trust")
	cmd.Flags().BoolVar(&f.failOnBroadTrust, "fail-on-broad-trust", false, "Fail CI gate (exit 1) on intentionally wide branch/repo wildcards")
	cmd.Flags().BoolVar(&f.redactEnabled, "redact", false, "Pseudonymize account IDs, role ARNs, app/project IDs, and org/repo names via HMAC-SHA256")
	cmd.Flags().StringVar(&f.redactKeyFile, "redact-key-file", "", "Optional 0600 key file for deterministic --redact output across runs")
	cmd.Flags().StringVar(&f.format, "format", "terminal", "Stdout output format: terminal, json, sarif, or markdown")
	cmd.Flags().StringVar(&f.jsonOut, "json-out", "", "Optional file path to write paperlock.report.v1 JSON (0600 permissions)")
	cmd.Flags().StringVar(&f.sarifOut, "sarif-out", "", "Optional file path to write SARIF 2.1.0 report (0600 permissions)")
	cmd.Flags().StringVar(&f.htmlOut, "html-out", "", "Optional file path to write self-contained static HTML report (0600 permissions)")
	cmd.Flags().StringVar(&f.summaryOut, "summary-out", "", "Optional file path to write GitHub Step Summary Markdown")
	return cmd
}

func runScan(cmd *cobra.Command, stdout io.Writer, f scanFlags) error {
	switch f.format {
	case "terminal", "json", "sarif", "markdown":
	default:
		return fmt.Errorf("unsupported --format %q (expected terminal, json, sarif, or markdown)", f.format)
	}

	sources := 0
	if f.cloudBundle != "" {
		sources++
	}
	if len(f.candidates) > 0 {
		sources++
	}
	if f.cloud.hasAny() {
		sources++
	}
	if sources == 0 {
		return errors.New("specify a cloud input: --candidate <path>, --cloud-bundle <file>, or live flags (--aws, --azure, --azure-subscription, --gcp-project)")
	}
	if sources > 1 {
		return errors.New("choose a single cloud input mode: --candidate, --cloud-bundle, or live cloud flags")
	}

	ctx := cmd.Context()
	var identities []domain.CloudIdentity

	switch {
	case len(f.candidates) > 0:
		var err error
		identities, err = candidate.LoadPaths(f.candidates)
		if err != nil {
			return err
		}
	case f.cloudBundle != "":
		rawCloud, err := os.ReadFile(f.cloudBundle)
		if err != nil {
			return fmt.Errorf("read cloud bundle: %w", err)
		}
		var cb domain.CloudBundle
		if err := json.Unmarshal(rawCloud, &cb); err != nil {
			return fmt.Errorf("decode cloud bundle %s: %w", f.cloudBundle, err)
		}
		identities = cb.Identities
	default:
		var err error
		identities, err = f.cloud.collectAll(ctx)
		if err != nil {
			return err
		}
	}

	var ghSnap domain.GitHubSnapshot
	if f.githubBundle != "" {
		rawGH, err := os.ReadFile(f.githubBundle)
		if err != nil {
			return fmt.Errorf("read github bundle: %w", err)
		}
		if err := json.Unmarshal(rawGH, &ghSnap); err != nil {
			return fmt.Errorf("decode github bundle %s: %w", f.githubBundle, err)
		}
	} else {
		plan := resolver.ExtractTargetPlan(identities)
		ghCol := githubprovider.NewCollector(githubprovider.Config{
			Token:     f.githubToken,
			BaseURL:   f.githubAPIURL,
			UserAgent: "paperlock/" + Version,
		})
		var err error
		ghSnap, err = ghCol.Collect(ctx, plan, false)
		if err != nil {
			return err
		}
	}

	rep, err := resolver.Evaluate(identities, ghSnap, resolver.Options{
		ExpectedOrgs:     f.expectedOrgs,
		FailOnBroadTrust: f.failOnBroadTrust,
	})
	if err != nil {
		return err
	}

	if f.redactEnabled || f.redactKeyFile != "" {
		red, err := redact.LoadOrCreateKey(f.redactKeyFile)
		if err != nil {
			return err
		}
		rep = red.RedactReport(rep)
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

	if f.sarifOut != "" {
		sarifBytes, err := output.MarshalSARIF(rep, Version)
		if err != nil {
			return err
		}
		if err := secureio.WriteFileAtomic(f.sarifOut, sarifBytes); err != nil {
			return err
		}
	}

	if f.htmlOut != "" {
		htmlBytes, err := output.MarshalHTML(rep)
		if err != nil {
			return err
		}
		if err := secureio.WriteFileAtomic(f.htmlOut, htmlBytes); err != nil {
			return err
		}
	}

	if f.summaryOut != "" {
		mdBytes := output.RenderMarkdownSummary(rep)
		if err := secureio.WriteFileAtomic(f.summaryOut, mdBytes); err != nil {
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
	case "sarif":
		sarifBytes, err := output.MarshalSARIF(rep, Version)
		if err != nil {
			return err
		}
		if _, err := stdout.Write(sarifBytes); err != nil {
			return err
		}
	case "markdown":
		if _, err := stdout.Write(output.RenderMarkdownSummary(rep)); err != nil {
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
