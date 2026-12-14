package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"time"

	"github.com/alephnull-sh/paperlock/internal/domain"
	"github.com/alephnull-sh/paperlock/internal/output"
	awsprovider "github.com/alephnull-sh/paperlock/internal/providers/aws"
	azureprovider "github.com/alephnull-sh/paperlock/internal/providers/azure"
	gcpprovider "github.com/alephnull-sh/paperlock/internal/providers/gcp"
	githubprovider "github.com/alephnull-sh/paperlock/internal/providers/github"
	"github.com/spf13/cobra"
)

type checkFlags struct {
	cloud        cloudFlags
	github       bool
	githubToken  string
	githubAPIURL string
	sampleOrg    string
	sampleRepo   string
	format       string
}

func newCheckCmd(stdout io.Writer) *cobra.Command {
	var f checkFlags
	cmd := &cobra.Command{
		Use:   "check",
		Short: "Verify cloud and GitHub API reachability and provable governance tier",
		RunE: func(cmd *cobra.Command, args []string) error {
			return runCheck(cmd, stdout, f)
		},
	}

	f.cloud.bind(cmd)
	cmd.Flags().BoolVar(&f.github, "github", true, "Probe GitHub REST API reachability and token permissions")
	cmd.Flags().StringVar(&f.githubToken, "github-token", "", "GitHub token override (defaults to PAPERLOCK_GITHUB_TOKEN / GITHUB_TOKEN / GH_TOKEN)")
	cmd.Flags().StringVar(&f.githubAPIURL, "github-api-url", "", "GitHub REST API base URL (defaults to https://api.github.com)")
	cmd.Flags().StringVar(&f.sampleOrg, "org", "", "Optional GitHub organization to probe OIDC customization visibility")
	cmd.Flags().StringVar(&f.sampleRepo, "repo", "", "Optional owner/repo to probe Ruleset and classic branch protection visibility")
	cmd.Flags().StringVar(&f.format, "format", "terminal", "Output format: terminal or json")
	return cmd
}

func runCheck(cmd *cobra.Command, stdout io.Writer, f checkFlags) error {
	if f.format != "terminal" && f.format != "json" {
		return fmt.Errorf("unsupported --format %q (expected terminal or json)", f.format)
	}
	ctx := cmd.Context()
	ua := "paperlock/" + Version

	rep := &domain.CheckReport{
		SchemaVersion: domain.CheckSchemaV1,
		CheckedAt:     time.Now().UTC(),
	}

	if f.cloud.aws {
		col, err := awsprovider.NewCollector(ctx, awsprovider.Config{
			Profile:      f.cloud.awsProfile,
			Region:       f.cloud.awsRegion,
			BaseEndpoint: f.cloud.awsEndpoint,
			UserAgent:    ua,
		})
		if err != nil {
			rep.Providers = append(rep.Providers, domain.ProviderCheck{
				Provider: "aws",
				Status:   domain.CheckFailed,
				Surfaces: []domain.SurfaceCheck{{Surface: "credentials", Status: domain.CheckFailed, Detail: err.Error()}},
			})
		} else {
			rep.Providers = append(rep.Providers, col.Check(ctx))
		}
	}

	if f.cloud.azureEntra || len(f.cloud.azureAppIDs) > 0 || len(f.cloud.azureSubs) > 0 {
		col, err := azureprovider.NewCollector(azureprovider.Config{
			IncludeEntraApps: f.cloud.azureEntra,
			AppIDs:           f.cloud.azureAppIDs,
			Subscriptions:    f.cloud.azureSubs,
			GraphBaseURL:     f.cloud.azureGraphBaseURL,
			ARMBaseURL:       f.cloud.azureARMBaseURL,
			UserAgent:        ua,
		})
		if err != nil {
			rep.Providers = append(rep.Providers, domain.ProviderCheck{
				Provider: "azure",
				Status:   domain.CheckFailed,
				Surfaces: []domain.SurfaceCheck{{Surface: "credentials", Status: domain.CheckFailed, Detail: err.Error()}},
			})
		} else {
			rep.Providers = append(rep.Providers, col.Check(ctx))
		}
	}

	if len(f.cloud.gcpProjects) > 0 {
		col, err := gcpprovider.NewCollector(ctx, gcpprovider.Config{
			Projects:   f.cloud.gcpProjects,
			IAMBaseURL: f.cloud.gcpIAMBaseURL,
			CRMBaseURL: f.cloud.gcpCRMBaseURL,
			UserAgent:  ua,
		})
		if err != nil {
			rep.Providers = append(rep.Providers, domain.ProviderCheck{
				Provider: "gcp",
				Status:   domain.CheckFailed,
				Surfaces: []domain.SurfaceCheck{{Surface: "credentials", Status: domain.CheckFailed, Detail: err.Error()}},
			})
		} else {
			rep.Providers = append(rep.Providers, col.Check(ctx))
		}
	}

	if f.github || !f.cloud.hasAny() {
		ghCol := githubprovider.NewCollector(githubprovider.Config{
			Token:     f.githubToken,
			BaseURL:   f.githubAPIURL,
			UserAgent: ua,
		})
		rep.Providers = append(rep.Providers, ghCol.Check(ctx, f.sampleOrg, f.sampleRepo))
	}

	for _, p := range rep.Providers {
		if p.Status != domain.CheckOK {
			rep.ExitCode = 2
			break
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
		if err := output.RenderCheckTerminal(stdout, rep); err != nil {
			return err
		}
	}

	if rep.ExitCode != 0 {
		return &ExitError{Code: rep.ExitCode}
	}
	return nil
}
