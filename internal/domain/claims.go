package domain

import (
	"fmt"
	"maps"
	"slices"
	"strconv"
)

const GitHubActionsIssuer = "https://token.actions.githubusercontent.com"

// ClaimBag is the canonical representation of an OIDC JWT evaluated against
// AWS IAM trust policies, Azure Entra FIC/FFIC, and GCP WIF CEL conditions.
type ClaimBag struct {
	Issuer    string         `json:"iss"`
	Subject   string         `json:"sub"`
	Audiences []string       `json:"aud"`
	Claims    map[string]any `json:"claims"`
}

// NewClaimBag constructs a normalized ClaimBag, syncing iss, sub, and aud into Claims.
func NewClaimBag(issuer, subject string, audiences []string, extra map[string]any) ClaimBag {
	claims := make(map[string]any, len(extra)+3)
	maps.Copy(claims, extra)
	claims["iss"] = issuer
	claims["sub"] = subject
	if len(audiences) == 1 {
		claims["aud"] = audiences[0]
	} else if len(audiences) > 1 {
		copied := slices.Clone(audiences)
		claims["aud"] = copied
	}
	return ClaimBag{
		Issuer:    issuer,
		Subject:   subject,
		Audiences: slices.Clone(audiences),
		Claims:    claims,
	}
}

// Clone returns a deep enough copy of ClaimBag to mutate top-level claims safely in probes.
func (b ClaimBag) Clone() ClaimBag {
	return NewClaimBag(b.Issuer, b.Subject, b.Audiences, b.Claims)
}

// String returns the scalar string representation of a claim if present.
func (b ClaimBag) String(key string) (string, bool) {
	vals, ok := b.Values(key)
	if !ok || len(vals) == 0 {
		return "", false
	}
	return vals[0], true
}

// Values returns one or more string values for a claim key, supporting string,
// []string, []any, int/int64, and bool claims uniformly across IAM evaluators.
func (b ClaimBag) Values(key string) ([]string, bool) {
	switch key {
	case "iss":
		if b.Issuer != "" {
			return []string{b.Issuer}, true
		}
	case "sub":
		if b.Subject != "" {
			return []string{b.Subject}, true
		}
	case "aud":
		if len(b.Audiences) > 0 {
			return slices.Clone(b.Audiences), true
		}
	}

	raw, exists := b.Claims[key]
	if !exists || raw == nil {
		return nil, false
	}
	switch v := raw.(type) {
	case string:
		return []string{v}, true
	case []string:
		return slices.Clone(v), true
	case []any:
		out := make([]string, 0, len(v))
		for _, item := range v {
			if item == nil {
				continue
			}
			out = append(out, scalarToString(item))
		}
		return out, true
	default:
		return []string{scalarToString(v)}, true
	}
}

// CELAssertionMap converts the ClaimBag into a map[string]any suitable for
// Google Cloud WIF CEL evaluation under the `assertion` variable.
func (b ClaimBag) CELAssertionMap() map[string]any {
	out := make(map[string]any, len(b.Claims)+3)
	maps.Copy(out, b.Claims)
	out["iss"] = b.Issuer
	out["sub"] = b.Subject
	if len(b.Audiences) == 1 {
		out["aud"] = b.Audiences[0]
	} else if len(b.Audiences) > 1 {
		out["aud"] = slices.Clone(b.Audiences)
	}
	return out
}

func scalarToString(v any) string {
	switch val := v.(type) {
	case string:
		return val
	case int:
		return strconv.Itoa(val)
	case int64:
		return strconv.FormatInt(val, 10)
	case uint64:
		return strconv.FormatUint(val, 10)
	case float64:
		if val == float64(int64(val)) {
			return strconv.FormatInt(int64(val), 10)
		}
		return strconv.FormatFloat(val, 'f', -1, 64)
	case bool:
		return strconv.FormatBool(val)
	default:
		return fmt.Sprint(val)
	}
}
