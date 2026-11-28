package redact

import (
	"cmp"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strings"

	"github.com/alephnull-sh/paperlock/internal/domain"
	"github.com/alephnull-sh/paperlock/internal/secureio"
)

var (
	awsAccountRe = regexp.MustCompile(`\b\d{12}\b`)
	uuidRe       = regexp.MustCompile(`(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b`)
	repoSubRe    = regexp.MustCompile(`repo:([^\s:"']+)`)
)

// Redactor deterministically pseudonymizes sensitive identifiers (account IDs,
// role ARNs, app/project IDs, org/repo names, environments, and witnesses) using
// HMAC-SHA256 while preserving finding classes, tiers, defect codes, and counts.
type Redactor struct {
	key []byte
}

// LoadOrCreateKey loads a 32-byte hex/raw key from keyFile (creating it with
// 0600 permissions if missing), or generates an ephemeral in-memory random key
// when keyFile is empty.
func LoadOrCreateKey(keyFile string) (*Redactor, error) {
	if strings.TrimSpace(keyFile) == "" {
		buf := make([]byte, 32)
		if _, err := rand.Read(buf); err != nil {
			return nil, fmt.Errorf("generate ephemeral redact key: %w", err)
		}
		return &Redactor{key: buf}, nil
	}

	raw, err := os.ReadFile(keyFile)
	if err == nil {
		trimmed := strings.TrimSpace(string(raw))
		if decoded, dErr := hex.DecodeString(trimmed); dErr == nil && len(decoded) >= 16 {
			return &Redactor{key: decoded}, nil
		}
		if len(trimmed) >= 16 {
			return &Redactor{key: []byte(trimmed)}, nil
		}
		return nil, fmt.Errorf("redact key file %s must contain at least 16 bytes", keyFile)
	}
	if !os.IsNotExist(err) {
		return nil, fmt.Errorf("read redact key file %s: %w", keyFile, err)
	}

	buf := make([]byte, 32)
	if _, rErr := rand.Read(buf); rErr != nil {
		return nil, fmt.Errorf("generate redact key: %w", rErr)
	}
	encoded := hex.EncodeToString(buf) + "\n"
	if wErr := secureio.WriteFileAtomic(keyFile, []byte(encoded)); wErr != nil {
		return nil, fmt.Errorf("write redact key file %s: %w", keyFile, wErr)
	}
	return &Redactor{key: buf}, nil
}

// NewWithKey creates a Redactor from a caller-supplied secret key.
func NewWithKey(key []byte) *Redactor {
	return &Redactor{key: key}
}

func (r *Redactor) token(prefix, val string) string {
	val = strings.TrimSpace(val)
	if val == "" || val == "*" {
		return val
	}
	mac := hmac.New(sha256.New, r.key)
	_, _ = mac.Write([]byte(prefix + ":" + val))
	sum := hex.EncodeToString(mac.Sum(nil))
	return fmt.Sprintf("%s-%s", prefix, sum[:10])
}

func (r *Redactor) redactRepoSlug(slug string) string {
	slug = strings.TrimSpace(slug)
	if slug == "" {
		return ""
	}
	parts := strings.SplitN(slug, "/", 2)
	if len(parts) == 2 {
		org := r.token("org", parts[0])
		if parts[1] == "*" {
			return org + "/*"
		}
		return org + "/" + r.token("repo", parts[1])
	}
	return r.token("target", slug)
}

func (r *Redactor) redactFreeText(s string, replacements map[string]string) string {
	if s == "" {
		return ""
	}
	keys := make([]string, 0, len(replacements))
	for raw := range replacements {
		if len(raw) >= 3 && raw != "*" && raw != "aws" && raw != "gcp" && raw != "azure" {
			keys = append(keys, raw)
		}
	}
	slices.SortFunc(keys, func(a, b string) int {
		if c := cmp.Compare(len(b), len(a)); c != 0 {
			return c
		}
		return cmp.Compare(a, b)
	})
	out := s
	for _, raw := range keys {
		out = strings.ReplaceAll(out, raw, replacements[raw])
	}
	out = awsAccountRe.ReplaceAllStringFunc(out, func(m string) string {
		return r.token("acct", m)
	})
	out = uuidRe.ReplaceAllStringFunc(out, func(m string) string {
		return r.token("uuid", strings.ToLower(m))
	})
	out = repoSubRe.ReplaceAllStringFunc(out, func(m string) string {
		body := strings.TrimPrefix(m, "repo:")
		return "repo:" + r.token("sub", body)
	})
	return out
}

// RedactReport returns a redacted copy of rep safe for external sharing or CI artifact upload.
func (r *Redactor) RedactReport(rep *domain.Report) *domain.Report {
	if rep == nil {
		return nil
	}
	cp := *rep
	cp.Results = make([]domain.IdentityResult, len(rep.Results))

	for i, res := range rep.Results {
		repl := make(map[string]string)

		origID := res.Identity
		redID := origID
		redID.ID = r.token(string(origID.Provider)+"-id", origID.ID)
		repl[origID.ID] = redID.ID

		if origID.Name != "" {
			redID.Name = r.token("name", origID.Name)
			repl[origID.Name] = redID.Name
		}
		if origID.AccountScope != "" {
			redID.AccountScope = r.token("scope", origID.AccountScope)
			repl[origID.AccountScope] = redID.AccountScope
		}
		if origID.SourceLocation != "" {
			redID.SourceLocation = r.token("src", origID.SourceLocation)
			repl[origID.SourceLocation] = redID.SourceLocation
		}
		// Strip raw cloud policy payloads in redacted reports so raw ARNs/orgs cannot leak
		redID.AWS = nil
		redID.Azure = nil
		redID.GCP = nil

		redFindings := make([]domain.Finding, len(res.Findings))
		for j, f := range res.Findings {
			rf := f
			rf.IdentityID = redID.ID
			rf.IdentityName = redID.Name
			rf.RuleID = r.token("rule", f.RuleID)
			if f.TargetRepo != "" {
				rf.TargetRepo = r.redactRepoSlug(f.TargetRepo)
				repl[f.TargetRepo] = rf.TargetRepo
				if parts := strings.SplitN(f.TargetRepo, "/", 2); len(parts) == 2 {
					repl[parts[0]] = r.token("org", parts[0])
					if parts[1] != "*" {
						repl[parts[1]] = r.token("repo", parts[1])
					}
				}
			}
			if f.TargetScope != "" {
				rf.TargetScope = r.token("scope", f.TargetScope)
				repl[f.TargetScope] = rf.TargetScope
				if envName, ok := strings.CutPrefix(f.TargetScope, "environment:"); ok && len(envName) >= 3 {
					repl[envName] = r.token("env", envName)
				}
				if brName, ok := strings.CutPrefix(f.TargetScope, "refs/heads/"); ok && len(brName) >= 3 && brName != "main" {
					repl[brName] = r.token("branch", brName)
				}
			}
			if f.SourceLocation != "" {
				rf.SourceLocation = r.token("src", f.SourceLocation)
				repl[f.SourceLocation] = rf.SourceLocation
			}
			if f.Witness != nil {
				w := *f.Witness
				w.Subject = "repo:" + r.token("sub", strings.TrimPrefix(w.Subject, "repo:"))
				if len(f.Witness.Claims) > 0 {
					w.Claims = make(map[string]string, len(f.Witness.Claims))
					for ck, cv := range f.Witness.Claims {
						w.Claims[ck] = r.token("claim", cv)
					}
				}
				rf.Witness = &w
			}
			rf.Summary = r.redactFreeText(f.Summary, repl)
			rf.Remediation = r.redactFreeText(f.Remediation, repl)
			redFindings[j] = rf
		}

		cp.Results[i] = domain.IdentityResult{
			Identity:   redID,
			WorstClass: res.WorstClass,
			WorstTier:  res.WorstTier,
			Gated:      res.Gated,
			Findings:   redFindings,
		}
	}
	return &cp
}
