package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/alephnull-sh/paperlock/internal/candidate"
	"github.com/alephnull-sh/paperlock/internal/domain"
	githubprovider "github.com/alephnull-sh/paperlock/internal/providers/github"
	"github.com/alephnull-sh/paperlock/internal/resolver"
	"github.com/alephnull-sh/paperlock/internal/secureio"
	"github.com/spf13/cobra"
)

func newCollectCmd(stdout, stderr io.Writer) *cobra.Command {
	collect := &cobra.Command{
		Use:   "collect",
		Short: "Export decoupled read-only cloud or GitHub governance snapshot bundles",
	}
	collect.AddCommand(
		newCollectCloudCmd(stdout, stderr),
		newCollectGitHubCmd(stdout, stderr),
	)
	return collect
}

type collectCloudFlags struct {
	cloud cloudFlags
	out   string
}

func newCollectCloudCmd(stdout, stderr io.Writer) *cobra.Command {
	var f collectCloudFlags
	cmd := &cobra.Command{
		Use:   "cloud",
		Short: "Export federated OIDC identities from AWS, Azure, and/or GCP to a bundle JSON",
		RunE: func(cmd *cobra.Command, args []string) error {
			if !f.cloud.hasAny() {
				return errors.New("specify at least one cloud source (--aws, --azure, --azure-app-id, --azure-subscription, or --gcp-project)")
			}
			ids, err := f.cloud.collectAll(cmd.Context())
			if err != nil {
				return err
			}
			bundle := domain.CloudBundle{
				SchemaVersion: domain.CloudBundleSchemaV1,
				CapturedAt:    time.Now().UTC(),
				Identities:    ids,
			}
			if err := writeBundleOutput(stdout, f.out, bundle); err != nil {
				return err
			}
			if f.out != "" && f.out != "-" {
				_, _ = fmt.Fprintf(stderr, "paperlock: wrote %d cloud identities to %s\n", len(ids), f.out)
			}
			return nil
		},
	}
	f.cloud.bind(cmd)
	cmd.Flags().StringVarP(&f.out, "out", "o", "", "Output file path (0600 permissions; '-' or empty writes to stdout)")
	return cmd
}

type collectGitHubFlags struct {
	orgs            []string
	repos           []string
	fromCloudBundle string
	fromCandidates  []string
	githubToken     string
	githubAPIURL    string
	out             string
}

func newCollectGitHubCmd(stdout, stderr io.Writer) *cobra.Command {
	var f collectGitHubFlags
	cmd := &cobra.Command{
		Use:   "github",
		Short: "Export read-only GitHub OIDC, ruleset, custom property, and environment governance",
		RunE: func(cmd *cobra.Command, args []string) error {
			var seedIdentities []domain.CloudIdentity
			enumerateOrgRepos := false

			if f.fromCloudBundle != "" {
				raw, err := os.ReadFile(f.fromCloudBundle)
				if err != nil {
					return fmt.Errorf("read --from-cloud-bundle: %w", err)
				}
				var cb domain.CloudBundle
				if err := json.Unmarshal(raw, &cb); err != nil {
					return fmt.Errorf("decode --from-cloud-bundle %s: %w", f.fromCloudBundle, err)
				}
				seedIdentities = append(seedIdentities, cb.Identities...)
			}
			if len(f.fromCandidates) > 0 {
				candIDs, err := candidate.LoadPaths(f.fromCandidates)
				if err != nil {
					return err
				}
				seedIdentities = append(seedIdentities, candIDs...)
			}

			plan := resolver.ExtractTargetPlan(seedIdentities)

			for _, org := range f.orgs {
				plan.AddOrg(org)
				enumerateOrgRepos = true
			}
			for _, repo := range f.repos {
				plan.AddRepo(repo)
			}

			if len(plan.Orgs) == 0 && len(plan.Repos) == 0 {
				return errors.New("specify --from-cloud-bundle, --from-candidate, --org, or --repo to select GitHub targets")
			}

			col := githubprovider.NewCollector(githubprovider.Config{
				Token:     f.githubToken,
				BaseURL:   f.githubAPIURL,
				UserAgent: "paperlock/" + Version,
			})
			snap, err := col.Collect(cmd.Context(), plan, enumerateOrgRepos)
			if err != nil {
				return err
			}
			if err := writeBundleOutput(stdout, f.out, snap); err != nil {
				return err
			}
			if f.out != "" && f.out != "-" {
				_, _ = fmt.Fprintf(stderr, "paperlock: wrote governance for %d org(s) and %d repo(s) to %s\n",
					len(snap.Orgs), len(snap.Repos), f.out)
			}
			return nil
		},
	}

	cmd.Flags().StringSliceVar(&f.orgs, "org", nil, "GitHub organization/owner login(s) to enumerate and collect")
	cmd.Flags().StringSliceVar(&f.repos, "repo", nil, "Explicit GitHub owner/repo target(s) to collect")
	cmd.Flags().StringVar(&f.fromCloudBundle, "from-cloud-bundle", "", "Collect only the GitHub orgs/repos/environments referenced by a cloud bundle")
	cmd.Flags().StringSliceVar(&f.fromCandidates, "from-candidate", nil, "Collect only the GitHub orgs/repos/environments referenced by a Terraform plan or policy JSON")
	cmd.Flags().StringVar(&f.githubToken, "github-token", "", "GitHub token override (defaults to PAPERLOCK_GITHUB_TOKEN / GITHUB_TOKEN / GH_TOKEN)")
	cmd.Flags().StringVar(&f.githubAPIURL, "github-api-url", "", "GitHub REST API base URL (defaults to https://api.github.com)")
	cmd.Flags().StringVarP(&f.out, "out", "o", "", "Output file path (0600 permissions; '-' or empty writes to stdout)")
	return cmd
}

func writeBundleOutput(stdout io.Writer, outPath string, payload any) error {
	encoded, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		return fmt.Errorf("encode bundle json: %w", err)
	}
	encoded = append(encoded, '\n')

	if outPath == "" || outPath == "-" {
		_, err := stdout.Write(encoded)
		return err
	}
	return secureio.WriteFileAtomic(outPath, encoded)
}
