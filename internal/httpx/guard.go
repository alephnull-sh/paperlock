package httpx

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	DefaultTimeout   = 30 * time.Second
	MaxResponseBytes = 16 * 1024 * 1024
)

// ErrWriteMethodBlocked is returned by ReadOnlyTransport if any code path ever
// attempts to send a mutating HTTP request.
var ErrWriteMethodBlocked = errors.New("paperlock read-only guard blocked non-read HTTP request")

var allowedAWSReadActions = map[string]struct{}{
	"GetCallerIdentity":          {},
	"ListOpenIDConnectProviders": {},
	"GetOpenIDConnectProvider":   {},
	"ListRoles":                  {},
	"ListAttachedRolePolicies":   {},
}

// ReadOnlyTransport wraps an http.RoundTripper and aborts any request that is
// not GET/HEAD or an explicitly allowlisted read-only POST query (AWS Query
// read-only IAM/STS actions and GCP IAM `:getIamPolicy`).
type ReadOnlyTransport struct {
	Base      http.RoundTripper
	UserAgent string
}

func (t *ReadOnlyTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if err := ValidateReadOnlyRequest(req); err != nil {
		return nil, err
	}
	cloned := req.Clone(req.Context())
	if t.UserAgent != "" && cloned.Header.Get("User-Agent") == "" {
		cloned.Header.Set("User-Agent", t.UserAgent)
	}
	base := t.Base
	if base == nil {
		base = http.DefaultTransport
	}
	return base.RoundTrip(cloned)
}

// ValidateReadOnlyRequest verifies that req uses GET/HEAD or an explicitly
// allowlisted read-only POST query action.
func ValidateReadOnlyRequest(req *http.Request) error {
	if req == nil || req.URL == nil {
		return fmt.Errorf("%w: nil request", ErrWriteMethodBlocked)
	}
	switch req.Method {
	case http.MethodGet, http.MethodHead:
		return nil
	case http.MethodPost:
		// 1. GCP IAM & Resource Manager read-only `:getIamPolicy` endpoint
		if strings.HasSuffix(req.URL.Path, ":getIamPolicy") {
			return nil
		}
		// 2. AWS Query protocol read-only IAM / STS actions (`Action=...` in x-www-form-urlencoded body)
		if isAllowedAWSQueryPost(req) {
			return nil
		}
		return fmt.Errorf("%w: POST %s is not on the read-only allowlist", ErrWriteMethodBlocked, req.URL.Redacted())
	default:
		return fmt.Errorf("%w: method %s on %s", ErrWriteMethodBlocked, req.Method, req.URL.Redacted())
	}
}

func isAllowedAWSQueryPost(req *http.Request) bool {
	if req.Body == nil {
		return false
	}
	bodyBytes, err := io.ReadAll(io.LimitReader(req.Body, 64*1024))
	req.Body = io.NopCloser(bytes.NewReader(bodyBytes))
	if err != nil {
		return false
	}
	vals, err := url.ParseQuery(string(bodyBytes))
	if err != nil {
		return false
	}
	action := vals.Get("Action")
	if action == "" {
		return false
	}
	_, ok := allowedAWSReadActions[action]
	return ok
}

// NewReadOnlyClient constructs an *http.Client guarded by ReadOnlyTransport.
func NewReadOnlyClient(timeout time.Duration, base http.RoundTripper, userAgent string) *http.Client {
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	if userAgent == "" {
		userAgent = "paperlock/dev"
	}
	return &http.Client{
		Timeout: timeout,
		Transport: &ReadOnlyTransport{
			Base:      base,
			UserAgent: userAgent,
		},
	}
}

// APIError captures non-2xx HTTP responses with structured status helpers.
type APIError struct {
	StatusCode int
	URL        string
	Message    string
	Headers    http.Header
}

func (e *APIError) Error() string {
	if e.Message != "" {
		return fmt.Sprintf("HTTP %d (%s): %s", e.StatusCode, e.URL, e.Message)
	}
	return fmt.Sprintf("HTTP %d (%s)", e.StatusCode, e.URL)
}

func (e *APIError) IsPermissionDenied() bool {
	return e.StatusCode == http.StatusUnauthorized || e.StatusCode == http.StatusForbidden
}

func (e *APIError) IsNotFound() bool {
	return e.StatusCode == http.StatusNotFound
}

// DoJSON executes a read-only HTTP request with bounded retries on 429/502/503/504
// and decodes a 2xx JSON response into dst (if non-nil). Returns (*http.Response, error).
func DoJSON(
	ctx context.Context,
	client *http.Client,
	method string,
	rawURL string,
	headers map[string]string,
	postBody []byte,
	dst any,
) (http.Header, error) {
	const maxAttempts = 3
	var lastErr error

	for attempt := 0; attempt < maxAttempts; attempt++ {
		var bodyReader io.Reader
		if len(postBody) > 0 {
			bodyReader = bytes.NewReader(postBody)
		}
		req, err := http.NewRequestWithContext(ctx, method, rawURL, bodyReader)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Accept", "application/json")
		if len(postBody) > 0 && req.Header.Get("Content-Type") == "" {
			req.Header.Set("Content-Type", "application/json")
		}
		for k, v := range headers {
			req.Header.Set(k, v)
		}

		resp, err := client.Do(req)
		if err != nil {
			if errors.Is(err, ErrWriteMethodBlocked) || ctx.Err() != nil {
				return nil, err
			}
			lastErr = err
			if attempt+1 < maxAttempts {
				sleepWithContext(ctx, backoffDuration(attempt, nil))
				continue
			}
			return nil, lastErr
		}

		respBody, readErr := io.ReadAll(io.LimitReader(resp.Body, MaxResponseBytes))
		_ = resp.Body.Close()
		if readErr != nil {
			return resp.Header, fmt.Errorf("read response %s: %w", rawURL, readErr)
		}

		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			if dst != nil && len(bytes.TrimSpace(respBody)) > 0 {
				if err := json.Unmarshal(respBody, dst); err != nil {
					return resp.Header, fmt.Errorf("decode json from %s: %w", rawURL, err)
				}
			}
			return resp.Header, nil
		}

		if shouldRetryStatus(resp.StatusCode, resp.Header) && attempt+1 < maxAttempts {
			sleepWithContext(ctx, backoffDuration(attempt, resp.Header))
			continue
		}

		return resp.Header, &APIError{
			StatusCode: resp.StatusCode,
			URL:        rawURL,
			Message:    extractErrorMessage(respBody),
			Headers:    resp.Header,
		}
	}

	return nil, lastErr
}

func shouldRetryStatus(code int, h http.Header) bool {
	if code == http.StatusTooManyRequests || code == http.StatusBadGateway || code == http.StatusServiceUnavailable || code == http.StatusGatewayTimeout {
		return true
	}
	// GitHub secondary rate limit sometimes returns 403 with Retry-After header
	if code == http.StatusForbidden && h != nil && h.Get("Retry-After") != "" {
		return true
	}
	return false
}

func backoffDuration(attempt int, h http.Header) time.Duration {
	if h != nil {
		if ra := strings.TrimSpace(h.Get("Retry-After")); ra != "" {
			if secs, err := strconv.Atoi(ra); err == nil && secs > 0 && secs <= 15 {
				return time.Duration(secs) * time.Second
			}
		}
	}
	return time.Duration(200*(1<<attempt)) * time.Millisecond
}

func sleepWithContext(ctx context.Context, d time.Duration) {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
	case <-timer.C:
	}
}

func extractErrorMessage(raw []byte) string {
	var envelope struct {
		Message string `json:"message"`
		Error   any    `json:"error"`
	}
	if err := json.Unmarshal(raw, &envelope); err == nil {
		if envelope.Message != "" {
			return envelope.Message
		}
		if m, ok := envelope.Error.(map[string]any); ok {
			if msg, ok := m["message"].(string); ok && msg != "" {
				return msg
			}
		}
		if s, ok := envelope.Error.(string); ok && s != "" {
			return s
		}
	}
	trimmed := strings.TrimSpace(string(raw))
	if len(trimmed) > 240 {
		return trimmed[:240] + "..."
	}
	return trimmed
}
