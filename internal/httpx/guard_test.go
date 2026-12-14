package httpx

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync/atomic"
	"testing"
	"time"
)

func TestReadOnlyTransportBlocksMutatingMethodsAndActions(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()

	client := NewReadOnlyClient(0, nil, "paperlock/test")

	// 1. GET allowed
	resp, err := client.Get(srv.URL + "/repos/acme/infra")
	if err != nil {
		t.Fatalf("expected GET to succeed, got %v", err)
	}
	_ = resp.Body.Close()

	// 2. GCP `:getIamPolicy` POST allowed
	resp, err = client.Post(srv.URL+"/v1/projects/p1:getIamPolicy", "application/json", bytes.NewReader([]byte(`{}`)))
	if err != nil {
		t.Fatalf("expected :getIamPolicy POST to succeed, got %v", err)
	}
	_ = resp.Body.Close()

	// 3. AWS Query `Action=ListRoles` and `Action=GetRolePolicy` POST allowed
	for _, act := range []string{"ListRoles", "GetRolePolicy"} {
		resp, err = client.Post(srv.URL+"/", "application/x-www-form-urlencoded", bytes.NewReader([]byte("Action="+act+"&Version=2010-05-08")))
		if err != nil {
			t.Fatalf("expected AWS %s POST to succeed, got %v", act, err)
		}
		_ = resp.Body.Close()
	}

	// 4. AWS Query mutating `Action=UpdateAssumeRolePolicy` POST BLOCKED!
	_, err = client.Post(srv.URL+"/", "application/x-www-form-urlencoded", bytes.NewReader([]byte("Action=UpdateAssumeRolePolicy&RoleName=prod")))
	if !errors.Is(err, ErrWriteMethodBlocked) {
		t.Fatalf("expected UpdateAssumeRolePolicy POST to be blocked, got %v", err)
	}

	// 5. GCP `:setIamPolicy` POST BLOCKED!
	_, err = client.Post(srv.URL+"/v1/projects/p1:setIamPolicy", "application/json", bytes.NewReader([]byte(`{}`)))
	if !errors.Is(err, ErrWriteMethodBlocked) {
		t.Fatalf("expected :setIamPolicy POST to be blocked, got %v", err)
	}

	// 6. PUT / DELETE / PATCH BLOCKED!
	for _, method := range []string{http.MethodPut, http.MethodDelete, http.MethodPatch} {
		req, _ := http.NewRequest(method, srv.URL+"/repos/acme/infra", nil)
		if _, err := client.Do(req); !errors.Is(err, ErrWriteMethodBlocked) {
			t.Fatalf("expected %s to be blocked, got %v", method, err)
		}
	}
}

func TestDoJSON_RetriesPrimaryRateLimitResetAndHonours60sBackoffCap(t *testing.T) {
	if d := backoffDuration(0, http.Header{"Retry-After": []string{"60"}}); d != 60*time.Second {
		t.Fatalf("expected Retry-After: 60 to yield 60s backoff (not fall back to 200ms), got %v", d)
	}

	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := calls.Add(1)
		if n == 1 {
			w.Header().Set("X-RateLimit-Remaining", "0")
			w.Header().Set("X-RateLimit-Reset", strconv.FormatInt(time.Now().Add(-1*time.Second).Unix(), 10))
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"message":"API rate limit exceeded"}`))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()

	client := NewReadOnlyClient(5*time.Second, nil, "paperlock/test")
	var out struct {
		OK bool `json:"ok"`
	}
	if _, err := DoJSON(context.Background(), client, http.MethodGet, srv.URL+"/repos/acme/infra", nil, nil, &out); err != nil || !out.OK {
		t.Fatalf("expected primary rate-limit 403 to retry and succeed, got err=%v out=%+v", err, out)
	}
	if calls.Load() != 2 {
		t.Fatalf("expected 2 HTTP attempts, got %d", calls.Load())
	}
}
