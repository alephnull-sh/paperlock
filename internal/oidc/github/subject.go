package githuboidc

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/alephnull-sh/paperlock/internal/domain"
)

// ReservedClaims cannot be shadowed by organization repository custom properties.
var reservedClaims = map[string]struct{}{
	"iss":                   {},
	"sub":                   {},
	"aud":                   {},
	"repository":            {},
	"repository_id":         {},
	"repository_owner":      {},
	"repository_owner_id":   {},
	"ref":                   {},
	"ref_type":              {},
	"ref_protected":         {},
	"repository_visibility": {},
	"environment":           {},
	"event_name":            {},
	"job_workflow_ref":      {},
	"workflow_ref":          {},
	"runner_environment":    {},
	"actor":                 {},
}

// SubjectMode controls whether token synthesis uses the repo's actual resolved
// OIDC subject template or forces default/immutable formatting (for drift checks).
type SubjectMode int

const (
	SubjectModeAuto SubjectMode = iota
	SubjectModeForceDefault
	SubjectModeForceImmutable
)

// TokenParams specifies the execution context for synthesizing a GitHub Actions OIDC JWT.
type TokenParams struct {
	Owner             string
	OwnerID           int64
	Repo              string
	RepoID            int64
	Audiences         []string
	Ref               string // e.g. "refs/heads/main", "refs/tags/v1.0.0", "refs/pull/1/merge"
	RefType           string // "branch" or "tag"
	Environment       string // optional GitHub Actions Environment name
	EventName         string // e.g. "push", "pull_request", "pull_request_target", "workflow_dispatch"
	WorkflowPath      string // e.g. ".github/workflows/deploy.yml" (same-repo workflow)
	WorkflowRef       string // defaults to Ref if empty
	JobWorkflowRef    string // optional explicit cross-repo reusable workflow ref ("org/shared/.github/workflows/w.yml@refs/heads/main")
	RunnerEnvironment string // defaults to "github-hosted"
	CustomProperties  map[string]string
	Mode              SubjectMode
	RepoGov           *domain.RepoGovernance
	OrgGov            *domain.OrgGovernance
}

// ResolveSubjectTemplate determines the effective OIDC `sub` claim customization
// and reports whether missing API permissions leave customization unverified.
func ResolveSubjectTemplate(repo *domain.RepoGovernance, org *domain.OrgGovernance) domain.Evidence[domain.OIDCSubjectCustomization] {
	if repo != nil {
		if repo.OIDCSubjectTemplate.IsUnverified() {
			return repo.OIDCSubjectTemplate
		}
		if repo.OIDCSubjectTemplate.IsVerified() && !repo.OIDCSubjectTemplate.Value.UseDefault {
			return repo.OIDCSubjectTemplate
		}
	}
	if org != nil {
		if org.OIDCSubjectTemplate.IsUnverified() {
			return org.OIDCSubjectTemplate
		}
		if org.OIDCSubjectTemplate.IsVerified() && !org.OIDCSubjectTemplate.Value.UseDefault {
			return org.OIDCSubjectTemplate
		}
	}
	return domain.Verified(domain.OIDCSubjectCustomization{UseDefault: true})
}

// SynthesizeToken builds a canonical OIDC ClaimBag mirroring GitHub Actions'
// exact JWT minting semantics, including cross-repository reusable workflow calls
// where `job_workflow_ref` differs from caller `repository` and `sub`.
func SynthesizeToken(p TokenParams) domain.ClaimBag {
	fullRepo := p.Owner + "/" + p.Repo
	ref := p.Ref
	if ref == "" {
		ref = "refs/heads/main"
	}
	refType := p.RefType
	if refType == "" {
		if strings.HasPrefix(ref, "refs/tags/") {
			refType = "tag"
		} else {
			refType = "branch"
		}
	}
	eventName := p.EventName
	if eventName == "" {
		eventName = "push"
	}
	wfPath := p.WorkflowPath
	if wfPath == "" {
		wfPath = ".github/workflows/ci.yml"
	}
	wfRef := p.WorkflowRef
	if wfRef == "" {
		wfRef = ref
	}
	runnerEnv := p.RunnerEnvironment
	if runnerEnv == "" {
		runnerEnv = "github-hosted"
	}

	jobWorkflowRef := p.JobWorkflowRef
	if jobWorkflowRef == "" {
		jobWorkflowRef = fmt.Sprintf("%s/%s@%s", fullRepo, wfPath, wfRef)
	}

	ownerIDStr := strconv.FormatInt(p.OwnerID, 10)
	repoIDStr := strconv.FormatInt(p.RepoID, 10)

	visibility := "private"
	refProtected := "false"
	if p.RepoGov != nil {
		if !p.RepoGov.Private {
			visibility = "public"
		}
		if strings.HasPrefix(ref, "refs/heads/") {
			brEv := p.RepoGov.ResolveBranchProtection(strings.TrimPrefix(ref, "refs/heads/"))
			if brEv.IsVerified() && brEv.Value.Protected {
				refProtected = "true"
			}
		} else if strings.HasPrefix(ref, "refs/tags/") {
			tgEv := p.RepoGov.ResolveTagProtection(strings.TrimPrefix(ref, "refs/tags/"))
			if tgEv.IsVerified() && tgEv.Value.Protected {
				refProtected = "true"
			}
		}
	}

	claims := map[string]any{
		"repository":            fullRepo,
		"repository_owner":      p.Owner,
		"repository_id":         repoIDStr,
		"repository_owner_id":   ownerIDStr,
		"repository_visibility": visibility,
		"ref":                   ref,
		"ref_type":              refType,
		"ref_protected":         refProtected,
		"event_name":            eventName,
		"job_workflow_ref":      jobWorkflowRef,
		"workflow_ref":          jobWorkflowRef,
		"runner_environment":    runnerEnv,
		"actor":                 "paperlock-probe",
	}
	// GitHub Actions omits `environment` altogether when a job targets no environment.
	if p.Environment != "" {
		claims["environment"] = p.Environment
	}

	if len(p.CustomProperties) > 0 {
		cpMap := make(map[string]any, len(p.CustomProperties))
		for k, v := range p.CustomProperties {
			cpMap[k] = v
			if _, reserved := reservedClaims[k]; !reserved {
				claims[k] = v
			}
			claims["custom_property:"+k] = v
		}
		claims["custom_properties"] = cpMap
	}

	sub := buildSubject(p, claims)
	auds := p.Audiences
	if len(auds) == 0 {
		auds = []string{"sts.amazonaws.com"}
	}
	return domain.NewClaimBag(domain.GitHubActionsIssuer, sub, auds, claims)
}

func buildSubject(p TokenParams, claims map[string]any) string {
	repoSegment := fmt.Sprintf("repo:%s/%s", p.Owner, p.Repo)
	if p.Mode == SubjectModeForceImmutable && p.OwnerID > 0 && p.RepoID > 0 {
		repoSegment = fmt.Sprintf("repo:%s@%d/%s@%d", p.Owner, p.OwnerID, p.Repo, p.RepoID)
	}

	contextSegment := buildContextSegment(p)

	if p.Mode != SubjectModeForceDefault {
		tmplEv := ResolveSubjectTemplate(p.RepoGov, p.OrgGov)
		if tmplEv.IsVerified() && !tmplEv.Value.UseDefault && len(tmplEv.Value.IncludeClaimKeys) > 0 {
			parts := make([]string, 0, len(tmplEv.Value.IncludeClaimKeys))
			for _, key := range tmplEv.Value.IncludeClaimKeys {
				switch key {
				case "repo":
					parts = append(parts, repoSegment)
				case "context":
					parts = append(parts, contextSegment)
				default:
					if raw, ok := claims[key]; ok && raw != nil {
						parts = append(parts, fmt.Sprintf("%s:%v", key, raw))
					} else if p.CustomProperties != nil {
						if cpVal, ok := p.CustomProperties[key]; ok {
							parts = append(parts, fmt.Sprintf("%s:%s", key, cpVal))
						}
					}
				}
			}
			if len(parts) > 0 {
				return strings.Join(parts, ":")
			}
		}
	}

	return repoSegment + ":" + contextSegment
}

func buildContextSegment(p TokenParams) string {
	if p.Environment != "" {
		return "environment:" + p.Environment
	}
	switch p.EventName {
	case "pull_request", "pull_request_review", "pull_request_review_comment":
		return "pull_request"
	default:
		ref := p.Ref
		if ref == "" {
			ref = "refs/heads/main"
		}
		return "ref:" + ref
	}
}
