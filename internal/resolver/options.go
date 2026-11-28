package resolver

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/alephnull-sh/paperlock/internal/domain"
	"github.com/alephnull-sh/paperlock/internal/policy"
	awspolicy "github.com/alephnull-sh/paperlock/internal/policy/aws"
	azurepolicy "github.com/alephnull-sh/paperlock/internal/policy/azure"
	gcppolicy "github.com/alephnull-sh/paperlock/internal/policy/gcp"
)

// Options configures cross-plane verification and CI gating policy.
type Options struct {
	// ExpectedOrgs optionally restricts trusted GitHub organizations; any trust
	// rule referencing an org outside this allowlist is flagged as `foreign-trust`.
	ExpectedOrgs []string

	// FailOnBroadTrust causes intentionally wide branch/repo wildcards
	// (`broad-trust`) to fail the CI gate even on non-admin/private targets.
	FailOnBroadTrust bool

	// Now overrides report generation timestamp when non-zero (for deterministic tests).
	Now time.Time
}

func (o Options) isForeignOrg(org string) bool {
	if org == "" || len(o.ExpectedOrgs) == 0 {
		return false
	}
	for _, allowed := range o.ExpectedOrgs {
		if strings.EqualFold(strings.TrimSpace(allowed), org) {
			return false
		}
	}
	return true
}

// CompileIdentity compiles a CloudIdentity's provider-specific trust rules.
func CompileIdentity(id domain.CloudIdentity) ([]policy.CompiledRule, error) {
	switch id.Provider {
	case domain.ProviderAWS:
		return awspolicy.Compile(id.AWS)
	case domain.ProviderAzure:
		return azurepolicy.Compile(id.Azure)
	case domain.ProviderGCP:
		return gcppolicy.Compile(id.GCP)
	default:
		return nil, fmt.Errorf("unsupported cloud provider %q on identity %q", id.Provider, id.ID)
	}
}

func shouldGateFinding(f domain.Finding, priv domain.PrivilegeTier, opts Options) bool {
	switch f.Class {
	case domain.ClassPaperLock, domain.ClassForeignTrust:
		return true
	case domain.ClassBroadTrust:
		if f.Tier == domain.TierInternetReachable {
			return true
		}
		if priv == domain.PrivilegeAdmin || priv == domain.PrivilegeMutating {
			return true
		}
		return opts.FailOnBroadTrust
	default:
		return false
	}
}

func makeWitness(persona domain.ReachabilityTier, bag domain.ClaimBag) *domain.TokenWitness {
	aud := ""
	if len(bag.Audiences) > 0 {
		aud = bag.Audiences[0]
	}
	interestingKeys := []string{
		"repository", "repository_owner", "repository_id", "repository_owner_id",
		"ref", "environment", "event_name", "job_workflow_ref",
	}
	claims := make(map[string]string)
	for _, k := range interestingKeys {
		if v, ok := bag.String(k); ok && v != "" {
			claims[k] = v
		}
	}
	for k, raw := range bag.Claims {
		if strings.HasPrefix(k, "custom_property:") {
			claims[k] = fmt.Sprint(raw)
		}
	}
	return &domain.TokenWitness{
		Persona:  persona,
		Issuer:   bag.Issuer,
		Audience: aud,
		Subject:  bag.Subject,
		Claims:   claims,
	}
}

func classSeverityOrder(c domain.FindingClass) int {
	switch c {
	case domain.ClassForeignTrust:
		return 5
	case domain.ClassPaperLock:
		return 4
	case domain.ClassBroadTrust:
		return 3
	case domain.ClassUnverified:
		return 2
	case domain.ClassVerified:
		return 1
	default:
		return 0
	}
}

func worstClassAndTier(findings []domain.Finding) (domain.FindingClass, domain.ReachabilityTier) {
	if len(findings) == 0 {
		return domain.ClassVerified, domain.TierReviewedGate
	}
	wc := findings[0].Class
	wt := findings[0].Tier
	for _, f := range findings[1:] {
		if classSeverityOrder(f.Class) > classSeverityOrder(wc) {
			wc = f.Class
		}
		if compareTier(f.Tier, wt) > 0 {
			wt = f.Tier
		}
	}
	return wc, wt
}

func compareTier(a, b domain.ReachabilityTier) int {
	order := []domain.ReachabilityTier{
		domain.TierReviewedGate,
		domain.TierUnverified,
		domain.TierOrphanedTrust,
		domain.TierClaimDrift,
		domain.TierSingleWriter,
		domain.TierAnyOrgRepo,
		domain.TierInternetReachable,
	}
	return slices.Index(order, a) - slices.Index(order, b)
}
