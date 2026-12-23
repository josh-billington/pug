package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/josh-billington/pug/internal/report"
	"github.com/josh-billington/pug/internal/rules"
	"github.com/josh-billington/pug/internal/setup"
)

const versionStub = "echo 1.0\n"

const opengrepStub = `
if [ "$1" = scan ]; then
	while [ "$1" != --output ]; do shift; done
	echo '{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"opengrep"}},"results":[]}]}' > "$2"
	exit 0
fi
echo 1.0
`

const gitStub = `
for arg; do
	[ "$arg" = clone ] && clone=1
	tree="$arg"
done
if [ -n "$clone" ]; then
	/bin/mkdir -p "$tree/.git"
	printf 'rules:\n  - id: eval\n    languages: [python]\n    severity: ERROR\n    message: eval\n    pattern: eval(...)\n    metadata:\n      category: security\n' > "$tree/eval.yaml"
	exit 0
fi
echo ` + rules.DefaultCommit + "\n"

const dockerStub = `
case "$1" in
info) echo 29.0 ;;
image) [ -e "$PUG_HOME/pulled" ] ;;
pull) echo "$2" > "$PUG_HOME/pulled" ;;
*) exit 1 ;;
esac
`

func stubTools(t *testing.T, stubs map[string]string) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the stub tools are shell scripts")
	}
	bin := t.TempDir()
	for name, script := range stubs {
		if err := os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/sh\n"+script), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	home := t.TempDir()
	t.Setenv("PATH", bin)
	t.Setenv("PUG_HOME", home)
	t.Setenv("HOME", t.TempDir())
	return home
}

func TestScanSetupUsesTheRulePackItInstalled(t *testing.T) {
	stubTools(t, map[string]string{"opengrep": opengrepStub, "git": gitStub})
	var stdout, stderr bytes.Buffer
	code := Execute(t.Context(), []string{"scan", t.TempDir(), "-c", "source", "--setup"}, &stdout, &stderr, "test")
	var r report.Report
	if err := json.Unmarshal(stdout.Bytes(), &r); err != nil || code != 0 || len(r.Checks) != 1 {
		t.Fatalf("exit=%d err=%v stdout=%s stderr=%s", code, err, &stdout, &stderr)
	}
	used := r.Checks[0].Rules
	if used == nil || len(used.Specs) != 1 || used.Specs[0] != "opengrep:security" || used.Packs["opengrep"] != rules.DefaultCommit {
		t.Fatalf("scan ignored the installed pack: %+v", used)
	}
}

func TestScanSetupKeepsChosenRules(t *testing.T) {
	home := stubTools(t, map[string]string{"opengrep": opengrepStub, "git": gitStub})
	var stdout, stderr bytes.Buffer
	if code := Execute(t.Context(), []string{"scan", t.TempDir(), "-c", "source", "--rules", "starter", "--setup"}, &stdout, &stderr, "test"); code != 0 {
		t.Fatalf("exit=%d stdout=%s stderr=%s", code, &stdout, &stderr)
	}
	if installed, err := rules.Installed(home, rules.DefaultPack); err != nil || installed {
		t.Fatalf("installed an unused rule pack: %v", err)
	}
}

func TestScanSetupPullsTheZAPImage(t *testing.T) {
	home := stubTools(t, map[string]string{"docker": dockerStub})
	var stdout, stderr bytes.Buffer
	image := "zap@sha256:" + strings.Repeat("a", 64)
	Execute(t.Context(), []string{"app", "http://127.0.0.1:8000", "--allow-active", "--checks", "zap", "--zap-image", image, "--setup"}, &stdout, &stderr, "test")
	if pulled, err := os.ReadFile(filepath.Join(home, "pulled")); err != nil || strings.TrimSpace(string(pulled)) != image {
		t.Fatalf("pulled %q, %v; stderr=%s", pulled, err, &stderr)
	}
	stdout.Reset()
	stderr.Reset()
	code := Execute(t.Context(), []string{"app", "http://127.0.0.1:8000", "--allow-active", "--checks", "zap", "--zap-image", "", "--setup"}, &stdout, &stderr, "test")
	if code != 2 || stdout.Len() != 0 {
		t.Fatalf("setup without a ZAP image: exit=%d stdout=%s stderr=%s", code, &stdout, &stderr)
	}
}

func TestSetupIsReadyWithoutTheRulePack(t *testing.T) {
	for _, tc := range []struct {
		name, status, detail string
		args                 []string
	}{
		{name: "git missing", status: "failed", detail: "git is required", args: []string{"setup", "--repo"}},
		{name: "check only", status: "missing", detail: "run pug setup", args: []string{"setup", "--repo", "--check"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stubTools(t, map[string]string{"gitleaks": versionStub, "actionlint": versionStub, "opengrep": versionStub, "trivy": versionStub})
			var stdout, stderr bytes.Buffer
			code := Execute(t.Context(), append(tc.args, "--format", "json"), &stdout, &stderr, "test")
			var result setup.Result
			if err := json.Unmarshal(stdout.Bytes(), &result); err != nil || code != 0 || !result.Ready || result.NextStep != "pug scan -o pug-report.json" {
				t.Fatalf("exit=%d err=%v stdout=%s stderr=%s", code, err, &stdout, &stderr)
			}
			pack := result.Resources[len(result.Resources)-1]
			if pack.Name != "opengrep-rules" || pack.Status != tc.status || !strings.Contains(pack.Detail, tc.detail) {
				t.Fatalf("resources: %+v", result.Resources)
			}
			stdout.Reset()
			code = Execute(t.Context(), tc.args, &stdout, &stderr, "test")
			text := stdout.String()
			for _, want := range []string{"opengrep-rules: " + tc.status, tc.detail, "Selected scanners are ready.", "Not ready: opengrep-rules."} {
				if code != 0 || !strings.Contains(text, want) {
					t.Fatalf("exit=%d, want %q in:\n%s", code, want, text)
				}
			}
		})
	}
}

func TestSetupSkillSucceedsWithoutAgents(t *testing.T) {
	stubTools(t, map[string]string{"gitleaks": versionStub})
	for _, tc := range []struct{ home, status string }{{t.TempDir(), "skill: missing"}, {"", "skill: failed"}} {
		t.Setenv("HOME", tc.home)
		var stdout, stderr bytes.Buffer
		code := Execute(t.Context(), []string{"setup", "--skill", "--tools", "gitleaks"}, &stdout, &stderr, "test")
		if code != 0 || !strings.Contains(stdout.String(), tc.status) || !strings.Contains(stdout.String(), "Not ready: skill.") {
			t.Fatalf("HOME=%q: exit=%d stdout=%s stderr=%s", tc.home, code, &stdout, &stderr)
		}
	}
}
