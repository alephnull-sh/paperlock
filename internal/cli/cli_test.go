package cli

import (
	"bytes"
	"encoding/json"
	"errors"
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
