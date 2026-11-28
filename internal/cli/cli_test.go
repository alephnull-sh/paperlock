package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/alephnull-sh/paperlock/internal/domain"
)

func TestScanBundlesEndToEndAndAtomicPermissions(t *testing.T) {
	var stdout, stderr bytes.Buffer
	tmpDir := t.TempDir()
	reportPath := filepath.Join(tmpDir, "report.json")

	cmd := NewRootCmd(&stdout, &stderr)
	cmd.SetArgs([]string{
		"scan",
		"--cloud-bundle", filepath.Join("..", "..", "testdata", "cloud-bundle.json"),
		"--github-bundle", filepath.Join("..", "..", "testdata", "github-bundle.json"),
		"--expected-org", "acme",
		"--json-out", reportPath,
	})

	err := cmd.Execute()
	var exitErr *ExitError
	if !errors.As(err, &exitErr) || exitErr.Code != 1 {
		t.Fatalf("expected ExitError{Code: 1}, got err=%v stderr=%s", err, stderr.String())
	}

	out := stdout.String()
	if !strings.Contains(out, "3 gated finding(s) across 4 federated identities") {
		t.Fatalf("unexpected terminal header:\n%s", out)
	}
	if !strings.Contains(out, "tf-plan-readonly") || !strings.Contains(out, "[non-gated]") {
		t.Fatalf("expected read-only broad-trust role to be reported as [non-gated]:\n%s", out)
	}

	if runtime.GOOS != "windows" {
		info, statErr := os.Stat(reportPath)
		if statErr != nil {
			t.Fatalf("stat report.json: %v", statErr)
		}
		if got := info.Mode().Perm(); got != 0o600 {
			t.Fatalf("expected 0600 permissions on report.json, got %04o", got)
		}
	}

	raw, err := os.ReadFile(reportPath)
	if err != nil {
		t.Fatalf("read report.json: %v", err)
	}
	var rep domain.Report
	if err := json.Unmarshal(raw, &rep); err != nil {
		t.Fatalf("decode report.json: %v", err)
	}
	if rep.Summary.PaperLockCount != 2 || rep.Summary.ExposedBroadCount != 1 || rep.Summary.BenignBroadCount != 1 {
		t.Fatalf("unexpected report summary: %+v", rep.Summary)
	}
}

func TestCheckAndCollectGitHubAndLiveScan(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/rate_limit":
			_, _ = w.Write([]byte(`{"resources":{"core":{"limit":5000,"remaining":4999}}}`))
		case "/user":
			_, _ = w.Write([]byte(`{"login":"sec-bot"}`))
		case "/users/acme":
			_, _ = w.Write([]byte(`{"login":"acme","id":98123,"type":"Organization"}`))
		case "/orgs/acme":
			_, _ = w.Write([]byte(`{"login":"acme","id":98123,"total_private_repos":5}`))
		case "/orgs/acme/actions/oidc/customization/sub":
			_, _ = w.Write([]byte(`{"use_default":true}`))
		case "/orgs/acme/properties/schema":
			_, _ = w.Write([]byte(`[]`))
		case "/repos/acme/infra":
			_, _ = w.Write([]byte(`{"id":1001,"name":"infra","full_name":"acme/infra","private":true,"default_branch":"main","created_at":"2025-01-01T00:00:00Z","owner":{"login":"acme","id":98123}}`))
		case "/repos/acme/infra/actions/oidc/customization/sub":
			_, _ = w.Write([]byte(`{"use_default":true}`))
		case "/repos/acme/infra/properties/values":
			_, _ = w.Write([]byte(`[]`))
		case "/repos/acme/infra/environments":
			// 0 reviewers on prod!
			_, _ = w.Write([]byte(`{"environments":[{"name":"prod","protection_rules":[]}]}`))
		case "/repos/acme/infra/rulesets":
			_, _ = w.Write([]byte(`[]`))
		case "/repos/acme/infra/rules/branches/main":
			_, _ = w.Write([]byte(`[{"type":"pull_request","ruleset_id":1,"parameters":{"required_approving_review_count":1}}]`))
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"message":"Not Found"}`))
		}
	}))
	defer srv.Close()

	// 1. Test `paperlock check`
	var chkOut, chkErr bytes.Buffer
	chkCmd := NewRootCmd(&chkOut, &chkErr)
	chkCmd.SetArgs([]string{
		"check",
		"--github-token", "ghs_dummy",
		"--github-api-url", srv.URL,
		"--org", "acme",
		"--repo", "acme/infra",
	})
	if err := chkCmd.Execute(); err != nil {
		t.Fatalf("expected check to exit 0, got err=%v stderr=%s out=%s", err, chkErr.String(), chkOut.String())
	}
	if !strings.Contains(chkOut.String(), "provable via rulesets") {
		t.Fatalf("expected rulesets provability in check output:\n%s", chkOut.String())
	}

	// 2. Test `paperlock collect github --from-cloud-bundle` + `paperlock scan` against live GitHub API
	tmpDir := t.TempDir()
	ghBundlePath := filepath.Join(tmpDir, "gh-collected.json")

	var colOut, colErr bytes.Buffer
	colCmd := NewRootCmd(&colOut, &colErr)
	colCmd.SetArgs([]string{
		"collect", "github",
		"--from-cloud-bundle", filepath.Join("..", "..", "testdata", "cloud-bundle.json"),
		"--github-token", "ghs_dummy",
		"--github-api-url", srv.URL,
		"-o", ghBundlePath,
	})
	if err := colCmd.Execute(); err != nil {
		t.Fatalf("collect github failed: %v stderr=%s", err, colErr.String())
	}

	// 3. Test `paperlock scan --cloud-bundle ...` resolving directly against live GitHub API (no --github-bundle!)
	var scanOut, scanErr bytes.Buffer
	scanCmd := NewRootCmd(&scanOut, &scanErr)
	scanCmd.SetArgs([]string{
		"scan",
		"--cloud-bundle", filepath.Join("..", "..", "testdata", "cloud-bundle.json"),
		"--github-token", "ghs_dummy",
		"--github-api-url", srv.URL,
		"--expected-org", "acme",
	})
	err := scanCmd.Execute()
	var exitErr *ExitError
	if !errors.As(err, &exitErr) || exitErr.Code != 1 {
		t.Fatalf("expected scan against live GitHub mock to exit 1, got err=%v", err)
	}
	if !strings.Contains(scanOut.String(), "paper-lock (single-writer-unreviewed) · acme/infra (environment:prod)") {
		t.Fatalf("expected hollow prod env paper-lock in live GitHub scan:\n%s", scanOut.String())
	}
}

func TestScanTerraformCandidateGate(t *testing.T) {
	var stdout, stderr bytes.Buffer
	cmd := NewRootCmd(&stdout, &stderr)
	cmd.SetArgs([]string{
		"scan",
		"--candidate", filepath.Join("..", "..", "testdata", "tfplan-candidate.json"),
		"--github-bundle", filepath.Join("..", "..", "testdata", "github-bundle.json"),
		"--expected-org", "acme",
	})

	err := cmd.Execute()
	var exitErr *ExitError
	if !errors.As(err, &exitErr) || exitErr.Code != 1 {
		t.Fatalf("expected ExitError{Code: 1} on Terraform plan candidate, got err=%v stderr=%s", err, stderr.String())
	}

	out := stdout.String()
	// Must include exact Terraform resource address provenance!
	if !strings.Contains(out, "tfplan-candidate.json#module.iam.aws_iam_role.prod_deploy") {
		t.Fatalf("expected Terraform module resource address in output:\n%s", out)
	}
	if !strings.Contains(out, "tfplan-candidate.json#azuread_application_flexible_federated_identity_credential.payments_main") {
		t.Fatalf("expected Terraform Azure FFIC resource address in output:\n%s", out)
	}
	if !strings.Contains(out, "tfplan-candidate.json#google_iam_workload_identity_pool_provider.github_prov") {
		t.Fatalf("expected Terraform GCP WIF resource address in output:\n%s", out)
	}
}
