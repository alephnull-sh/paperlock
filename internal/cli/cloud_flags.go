package cli

import (
	"context"

	"github.com/alephnull-sh/paperlock/internal/domain"
	awsprovider "github.com/alephnull-sh/paperlock/internal/providers/aws"
	azureprovider "github.com/alephnull-sh/paperlock/internal/providers/azure"
	gcpprovider "github.com/alephnull-sh/paperlock/internal/providers/gcp"
	"github.com/spf13/cobra"
)

type cloudFlags struct {
	aws               bool
	awsProfile        string
	awsRegion         string
	awsEndpoint       string
	azureEntra        bool
	azureAppIDs       []string
	azureSubs         []string
	azureGraphBaseURL string
	azureARMBaseURL   string
	gcpProjects       []string
	gcpIAMBaseURL     string
	gcpCRMBaseURL     string
}

func (cf *cloudFlags) bind(cmd *cobra.Command) {
	cmd.Flags().BoolVar(&cf.aws, "aws", false, "Discover GitHub OIDC IAM roles in AWS")
	cmd.Flags().StringVar(&cf.awsProfile, "aws-profile", "", "AWS shared configuration profile name")
	cmd.Flags().StringVar(&cf.awsRegion, "aws-region", "", "AWS region override (IAM defaults to us-east-1)")
	cmd.Flags().StringVar(&cf.awsEndpoint, "aws-endpoint", "", "Custom AWS IAM/STS endpoint URL")
	_ = cmd.Flags().MarkHidden("aws-endpoint")

	cmd.Flags().BoolVar(&cf.azureEntra, "azure", false, "Discover all Entra ID App Registration FICs and Flexible FICs (Graph /beta)")
	cmd.Flags().StringSliceVar(&cf.azureAppIDs, "azure-app-id", nil, "Target specific Entra Application client/object ID(s) without full tenant enumeration")
	cmd.Flags().StringSliceVar(&cf.azureSubs, "azure-subscription", nil, "Azure subscription ID(s) to scan for User-Assigned Managed Identity FICs/FFICs")
	cmd.Flags().StringVar(&cf.azureGraphBaseURL, "azure-graph-url", "", "Custom Microsoft Graph base URL")
	cmd.Flags().StringVar(&cf.azureARMBaseURL, "azure-arm-url", "", "Custom Azure Resource Manager base URL")
	_ = cmd.Flags().MarkHidden("azure-graph-url")
	_ = cmd.Flags().MarkHidden("azure-arm-url")

	cmd.Flags().StringSliceVar(&cf.gcpProjects, "gcp-project", nil, "Google Cloud project ID(s) to scan for Workload Identity Federation pools and bindings")
	cmd.Flags().StringVar(&cf.gcpIAMBaseURL, "gcp-iam-url", "", "Custom GCP IAM API base URL")
	cmd.Flags().StringVar(&cf.gcpCRMBaseURL, "gcp-crm-url", "", "Custom GCP Cloud Resource Manager API base URL")
	_ = cmd.Flags().MarkHidden("gcp-iam-url")
	_ = cmd.Flags().MarkHidden("gcp-crm-url")
}

func (cf cloudFlags) hasAny() bool {
	return cf.aws || cf.azureEntra || len(cf.azureAppIDs) > 0 || len(cf.azureSubs) > 0 || len(cf.gcpProjects) > 0
}

func (cf cloudFlags) userAgent() string {
	return "paperlock/" + Version
}

func (cf cloudFlags) collectAll(ctx context.Context) ([]domain.CloudIdentity, error) {
	var all []domain.CloudIdentity

	if cf.aws {
		col, err := awsprovider.NewCollector(ctx, awsprovider.Config{
			Profile:      cf.awsProfile,
			Region:       cf.awsRegion,
			BaseEndpoint: cf.awsEndpoint,
			UserAgent:    cf.userAgent(),
		})
		if err != nil {
			return nil, err
		}
		ids, err := col.Collect(ctx)
		if err != nil {
			return nil, err
		}
		all = append(all, ids...)
	}

	if cf.azureEntra || len(cf.azureAppIDs) > 0 || len(cf.azureSubs) > 0 {
		col, err := azureprovider.NewCollector(azureprovider.Config{
			IncludeEntraApps: cf.azureEntra,
			AppIDs:           cf.azureAppIDs,
			Subscriptions:    cf.azureSubs,
			GraphBaseURL:     cf.azureGraphBaseURL,
			ARMBaseURL:       cf.azureARMBaseURL,
			UserAgent:        cf.userAgent(),
		})
		if err != nil {
			return nil, err
		}
		ids, err := col.Collect(ctx)
		if err != nil {
			return nil, err
		}
		all = append(all, ids...)
	}

	if len(cf.gcpProjects) > 0 {
		col, err := gcpprovider.NewCollector(ctx, gcpprovider.Config{
			Projects:   cf.gcpProjects,
			IAMBaseURL: cf.gcpIAMBaseURL,
			CRMBaseURL: cf.gcpCRMBaseURL,
			UserAgent:  cf.userAgent(),
		})
		if err != nil {
			return nil, err
		}
		ids, err := col.Collect(ctx)
		if err != nil {
			return nil, err
		}
		all = append(all, ids...)
	}

	return all, nil
}
