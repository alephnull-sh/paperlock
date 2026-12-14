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
	sarifPath := filepath.Join(tmpDir, "report.sarif")
	summaryPath := filepath.Join(tmpDir, "summary.md")

	// Pre-populate summaryPath to verify --summary-out appends rather than clobbering $GITHUB_STEP_SUMMARY!
	if err := os.WriteFile(summaryPath, []byte("### Earlier CI Step\n\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	cmd := NewRootCmd(&stdout, &stderr)
	cmd.SetArgs([]string{
		"scan",
		"--verbose",
		"--cloud-bundle", filepath.Join("..", "..", "testdata", "cloud-bundle.json"),
		"--github-bundle", filepath.Join("..", "..", "testdata", "github-bundle.json"),
		"--expected-org", "acme",
		"--json-out", reportPath,
		"--sarif-out", sarifPath,
		"--summary-out", summaryPath,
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
	if !strings.Contains(out, "Witness aud:") {
		t.Fatalf("expected --verbose terminal output to include Witness aud:\n%s", out)
	}

	if runtime.GOOS != "windows" {
		for _, p := range []string{reportPath, sarifPath, summaryPath} {
			info, statErr := os.Stat(p)
			if statErr != nil {
				t.Fatalf("stat %s: %v", p, statErr)
			}
			if got := info.Mode().Perm(); got != 0o600 {
				t.Fatalf("expected 0600 permissions on %s, got %04o", p, got)
			}
		}
	}

	rawSummary, err := os.ReadFile(summaryPath)
	if err != nil {
		t.Fatalf("read summary.md: %v", err)
	}
	if !strings.HasPrefix(string(rawSummary), "### Earlier CI Step\n\n") || !strings.Contains(string(rawSummary), "`paperlock`") {
		t.Fatalf("expected --summary-out to preserve existing $GITHUB_STEP_SUMMARY content:\n%s", string(rawSummary))
	}

	// Verify SARIF 2.1.0 output with partialFingerprints
	rawSARIF, err := os.ReadFile(sarifPath)
	if err != nil {
		t.Fatalf("read sarif: %v", err)
	}
	var sarifDoc struct {
		Version string `json:"version"`
		Runs    []struct {
			Results []struct {
				PartialFingerprints map[string]string `json:"partialFingerprints"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(rawSARIF, &sarifDoc); err != nil {
		t.Fatalf("decode sarif: %v", err)
	}
	if sarifDoc.Version != "2.1.0" || len(sarifDoc.Runs) != 1 || len(sarifDoc.Runs[0].Results) != 4 {
		t.Fatalf("unexpected sarif structure: %+v", sarifDoc)
	}
	if sarifDoc.Runs[0].Results[0].PartialFingerprints["paperlockFindingHash/v1"] == "" {
		t.Fatalf("expected SARIF result partialFingerprints to be populated")
	}

	rawJSON, err := os.ReadFile(reportPath)
	if err != nil {
		t.Fatalf("read report.json: %v", err)
	}
	var rep domain.Report
	if err := json.Unmarshal(rawJSON, &rep); err != nil {
		t.Fatalf("decode report.json: %v", err)
	}
	if rep.Summary.PaperLockCount != 2 || rep.Summary.ExposedBroadCount != 1 || rep.Summary.BenignBroadCount != 1 {
		t.Fatalf("unexpected report summary: %+v", rep.Summary)
	}
}

func TestSetupCommand(t *testing.T) {
	var setupOut, setupErr bytes.Buffer
	setupCmd := NewRootCmd(&setupOut, &setupErr)
	setupCmd.SetArgs([]string{"setup", "all"})
	if err := setupCmd.Execute(); err != nil {
		t.Fatalf("setup all failed: %v", err)
	}
	for _, kw := range []string{"iam:ListRoles", "Application.Read.All", "workloadIdentityPoolViewer", "bypass_actors"} {
		if !strings.Contains(setupOut.String(), kw) {
			t.Fatalf("setup output missing %q", kw)
		}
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
			_, _ = w.Write([]byte(`{"environments":[{"name":"prod","protection_rules":[]}]}`))
		case "/repos/acme/infra/rulesets":
			_, _ = w.Write([]byte(`[{"id":1,"name":"main-pr","target":"branch","enforcement":"active"}]`))
		case "/repos/acme/infra/rulesets/1":
			_, _ = w.Write([]byte(`{"id":1,"name":"main-pr","target":"branch","enforcement":"active","bypass_actors":[],"conditions":{"ref_name":{"include":["~DEFAULT_BRANCH"]}},"rules":[{"type":"pull_request","parameters":{"required_approving_review_count":1}}]}`))
		case "/repos/acme/infra/rules/branches/main":
			_, _ = w.Write([]byte(`[{"type":"pull_request","ruleset_id":1,"parameters":{"required_approving_review_count":1}}]`))
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"message":"Not Found"}`))
		}
	}))
	defer srv.Close()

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
	for _, wantAddr := range []string{
		"tfplan-candidate.json#module.iam.aws_iam_role.prod_deploy",
		"tfplan-candidate.json#azuread_application_flexible_federated_identity_credential.payments_main",
		"tfplan-candidate.json#google_iam_workload_identity_pool_provider.github_prov",
	} {
		if !strings.Contains(out, wantAddr) {
			t.Fatalf("expected %q in output:\n%s", wantAddr, out)
		}
	}
}
