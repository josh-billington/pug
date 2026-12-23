package setup

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/josh-billington/pug/internal/rules"
	"github.com/josh-billington/pug/internal/runner"
	"github.com/josh-billington/pug/internal/scanner"
	"github.com/josh-billington/pug/internal/tools"
	"github.com/josh-billington/pug/skills"
)

func TestSetupInstallsOnlyMissingToolsAndCanRetry(t *testing.T) {
	installed := map[string]bool{"gitleaks": true}
	attempts := map[string]int{}
	var mu sync.Mutex
	databases := 0
	e := engine{
		home: t.TempDir(),
		lookup: func(name string) (string, error) {
			mu.Lock()
			defer mu.Unlock()
			if installed[name] {
				return "/tools/" + name, nil
			}
			return "", exec.ErrNotFound
		},
		run: func(_ context.Context, invocation runner.Invocation) runner.Result {
			mu.Lock()
			defer mu.Unlock()
			if slices.Contains(invocation.Args, "--download-db-only") {
				databases++
			}
			return runner.Result{Stdout: []byte("1.0")}
		},
		install: func(_ context.Context, name string) (string, error) {
			mu.Lock()
			defer mu.Unlock()
			attempts[name]++
			if name == "trivy" && attempts[name] == 1 {
				return "", errors.New("network offline")
			}
			installed[name] = true
			return "/tools/" + name, nil
		},
	}
	options := Options{Tools: []string{"gitleaks", "trivy", "nuclei"}, Database: true, Timeout: time.Minute}
	var progress bytes.Buffer
	first := e.setup(t.Context(), options, &progress)
	if first.Ready || first.Tools[0].Status != "ready" || first.Tools[1].Status != "failed" || first.Tools[2].Status != "installed" || len(first.Resources) != 0 {
		t.Fatalf("unexpected first result: %+v", first)
	}
	second := e.setup(t.Context(), options, io.Discard)
	if !second.Ready || attempts["gitleaks"] != 0 || attempts["trivy"] != 2 || attempts["nuclei"] != 1 || databases != 1 || len(second.Resources) != 1 || second.Resources[0].Status != "ready" {
		t.Fatalf("retry reinstalled working tools: %+v, attempts=%v", second, attempts)
	}
}

func TestCheckOnlyDoesNotInstallAndBrokenToolsAreNotOverwritten(t *testing.T) {
	e := engine{
		home: t.TempDir(),
		lookup: func(name string) (string, error) {
			if name == "gitleaks" {
				return "/tools/gitleaks", nil
			}
			return "", exec.ErrNotFound
		},
		run: func(context.Context, runner.Invocation) runner.Result {
			return runner.Result{Err: errors.New("broken executable"), ExitCode: 1}
		},
		install: func(context.Context, string) (string, error) {
			t.Fatal("check-only or an existing executable triggered an installation")
			return "", nil
		},
	}
	result := e.setup(t.Context(), Options{CheckOnly: true, Tools: []string{"gitleaks", "nuclei"}, Timeout: time.Minute}, io.Discard)
	if result.Ready || result.Tools[0].Status != "failed" || result.Tools[1].Status != "missing" {
		t.Fatalf("wrong readiness: %+v", result)
	}
	result = e.setup(t.Context(), Options{Tools: []string{"gitleaks"}, Timeout: time.Minute}, io.Discard)
	if result.Ready {
		t.Fatal("broken executable reported ready")
	}
}

func TestZAPSetupPullsOnlyWhenRequestedAndMissing(t *testing.T) {
	for _, check := range []bool{false, true} {
		for _, present := range []bool{false, true} {
			pulls := 0
			available := present
			e := engine{
				home:   t.TempDir(),
				lookup: func(name string) (string, error) { return name, nil },
				run: func(_ context.Context, invocation runner.Invocation) runner.Result {
					if invocation.Program == "docker" && invocation.Args[0] == "pull" {
						pulls++
						available = true
					}
					if invocation.Program == "docker" && invocation.Args[0] == "image" && !available {
						return runner.Result{Err: errors.New("no image"), ExitCode: 1}
					}
					return runner.Result{Stdout: []byte("1.0")}
				},
			}
			options := Options{CheckOnly: check, WithZAP: true, ZAPImage: tools.ZAPImage, Tools: []string{"gitleaks"}, Timeout: time.Minute}
			var progress bytes.Buffer
			result := e.setup(t.Context(), options, &progress)
			if !strings.Contains(progress.String(), "  zap ") {
				t.Fatalf("no ZAP result line: %q", progress.String())
			}
			wantPulls := 0
			if !check && !present {
				wantPulls = 1
			}
			if pulls != wantPulls || result.Ready != available {
				t.Fatalf("check=%t present=%t: pulls=%d result=%+v", check, present, pulls, result)
			}
		}
	}
}

func TestSetupCancellationAndValidation(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	e := engine{lookup: func(string) (string, error) { return "", exec.ErrNotFound }}
	result := e.setup(ctx, Options{Tools: NativeTools, Timeout: time.Minute}, io.Discard)
	if result.Ready || len(result.Tools) != len(NativeTools) {
		t.Fatalf("cancelled setup lost coverage: %+v", result)
	}
	for _, options := range []Options{
		{},
		{Tools: []string{"unknown"}, Timeout: time.Minute},
		{Tools: []string{"trivy", "trivy"}, Timeout: time.Minute},
		{Tools: NativeTools, Timeout: -time.Second},
		{Tools: NativeTools, Timeout: time.Minute, WithZAP: true, ZAPImage: "zap:latest"},
		{Timeout: time.Minute},
		{Timeout: time.Minute, Database: true},
		{Tools: []string{"opengrep"}, Timeout: time.Minute, Database: true},
	} {
		if err := Validate(options); err == nil {
			t.Fatalf("accepted invalid options: %+v", options)
		}
	}
	if err := Validate(Options{Timeout: time.Minute, WithZAP: true, ZAPImage: tools.ZAPImage}); err != nil {
		t.Fatalf("rejected a ZAP-only setup: %v", err)
	}
}

func TestSchemathesisUsesPrivateEnvironmentWithoutProjectConfig(t *testing.T) {
	t.Setenv("UV_TOOL_BIN_DIR", "/unrelated")
	e := engine{
		home: t.TempDir(), lookup: func(string) (string, error) { return "/tools/uv", nil },
		run: func(_ context.Context, invocation runner.Invocation) runner.Result {
			args := strings.Join(invocation.Args, " ")
			if !strings.Contains(args, "--no-config") || !strings.Contains(args, "--managed-python") || !strings.Contains(args, "schemathesis==4.33.2") {
				t.Fatalf("unsafe tool install: %+v", invocation)
			}
			count := 0
			for _, value := range invocation.Env {
				if strings.HasPrefix(value, "UV_TOOL_BIN_DIR=") {
					count++
					if strings.Contains(value, "/unrelated") {
						t.Fatal("inherited conflicting tool directory")
					}
				}
			}
			if count != 1 {
				t.Fatalf("expected one bin directory, got %d", count)
			}
			return runner.Result{}
		},
	}
	if _, err := e.installTool(t.Context(), "schemathesis"); err != nil {
		t.Fatal(err)
	}
}

func TestNextStepUsesOnlyPreparedChecks(t *testing.T) {
	for _, tc := range []struct {
		tools []string
		want  string
	}{
		{NativeTools, "pug scan -o pug-report.json"},
		{[]string{"gitleaks"}, "pug scan -c secrets -o pug-report.json"},
		{[]string{"trufflehog"}, "pug scan -c secrets-history -o pug-report.json"},
		{[]string{"naabu"}, "pug net 127.0.0.1 --ports 1-1024 --expect 22 --allow-active"},
		{[]string{"trivy"}, "pug scan -c dependencies,infra -o pug-report.json"},
		{[]string{"nuclei"}, "pug app http://127.0.0.1:8000 --allow-active --checks exposure --templates /path/to/reviewed-templates"},
	} {
		if got := nextStep(Options{Tools: tc.tools}); got != tc.want {
			t.Fatalf("next step for %v: %q", tc.tools, got)
		}
	}
}

func TestUnsupportedLibcDoesNotDownload(t *testing.T) {
	e := engine{platform: "linux-musl/arm64"}
	if _, err := e.installTool(t.Context(), "opengrep"); err == nil || !strings.Contains(err.Error(), "glibc") {
		t.Fatalf("missing actionable libc error: %v", err)
	}
}

func TestDatabaseFailureIsReportedWithoutBlockingScanners(t *testing.T) {
	e := engine{
		home:   t.TempDir(),
		lookup: func(name string) (string, error) { return name, nil },
		run: func(_ context.Context, invocation runner.Invocation) runner.Result {
			if slices.Contains(invocation.Args, "--download-db-only") {
				return runner.Result{Err: errors.New("exit status 1"), ExitCode: 1, Stderr: []byte("registry offline")}
			}
			return runner.Result{Stdout: []byte("1.0")}
		},
	}
	result := e.setup(t.Context(), Options{Tools: []string{"trivy"}, Database: true, Timeout: time.Minute}, io.Discard)
	if !result.Ready || result.Tools[0].Status != "ready" || len(result.Resources) != 1 || result.Resources[0].Status != "failed" || !strings.Contains(result.Resources[0].Detail, "registry offline") {
		t.Fatalf("database failure hidden: %+v", result)
	}
	checked := e.setup(t.Context(), Options{Tools: []string{"trivy"}, Database: true, CheckOnly: true, Timeout: time.Minute}, io.Discard)
	if !checked.Ready || len(checked.Resources) != 0 {
		t.Fatalf("check-only downloaded the database: %+v", checked)
	}
}

func TestInstallSkills(t *testing.T) {
	home := t.TempDir()
	if results := installSkills(home, false); len(results) != 1 || results[0].Status != "missing" {
		t.Fatalf("no agents: %+v", results)
	}
	for _, dir := range []string{".claude", ".codex"} {
		if err := os.Mkdir(filepath.Join(home, dir), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	paths := []string{filepath.Join(home, ".claude/skills/pug/SKILL.md"), filepath.Join(home, ".agents/skills/pug/SKILL.md")}
	expect := func(checkOnly bool, status string) {
		t.Helper()
		results := installSkills(home, checkOnly)
		if len(results) != len(paths) {
			t.Fatalf("results: %+v", results)
		}
		for index, result := range results {
			if result.Status != status || result.Path != paths[index] {
				t.Fatalf("want %s at %s: %+v", status, paths[index], result)
			}
		}
	}
	expect(true, "missing")
	if _, err := os.Stat(paths[0]); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("check-only wrote a skill: %v", err)
	}
	expect(false, "installed")
	expect(false, "ready")
	for _, path := range paths {
		if err := os.WriteFile(path, []byte("edited"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	expect(false, "installed")
	for _, path := range paths {
		current, err := os.ReadFile(path)
		previous, previousErr := os.ReadFile(path + ".previous")
		if err != nil || previousErr != nil || !slices.Equal(current, skills.Pug) || string(previous) != "edited" {
			t.Fatalf("upgrade lost content: %v, %v, previous=%q", err, previousErr, previous)
		}
	}
}

func TestRepeatedSkillUpgradesKeepEveryBackup(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "SKILL.md")
	for _, upgrade := range []struct{ content, backup string }{
		{"first edit", "SKILL.md.previous"},
		{"second edit", "SKILL.md.previous-2"},
		{"third edit", "SKILL.md.previous-3"},
	} {
		if err := os.WriteFile(path, []byte(upgrade.content), 0o600); err != nil {
			t.Fatal(err)
		}
		tool := installSkill("skill", dir, false)
		if tool.Status != "installed" || tool.Detail != "previous version saved as "+upgrade.backup {
			t.Fatalf("upgrade over %q: %+v", upgrade.content, tool)
		}
	}
	for name, want := range map[string]string{
		"SKILL.md": string(skills.Pug), "SKILL.md.previous": "first edit", "SKILL.md.previous-2": "second edit", "SKILL.md.previous-3": "third edit",
	} {
		if data, err := os.ReadFile(filepath.Join(dir, name)); err != nil || string(data) != want {
			t.Fatalf("%s = %.40q, %v", name, data, err)
		}
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 4 {
		t.Fatalf("left temporary files: %v, %v", entries, err)
	}
}

func TestSkillHomeFailureKeepsTheRestOfTheResult(t *testing.T) {
	e := engine{
		home:     t.TempDir(),
		userHome: func() (string, error) { return "", errors.New("$HOME is not defined") },
		lookup:   func(name string) (string, error) { return name, nil },
		run:      func(context.Context, runner.Invocation) runner.Result { return runner.Result{Stdout: []byte("1.0")} },
	}
	var progress bytes.Buffer
	result := e.setup(t.Context(), Options{Tools: []string{"gitleaks"}, WithSkill: true, Timeout: time.Minute}, &progress)
	if !result.Ready || result.Tools[0].Status != "ready" || len(result.Resources) != 1 || result.Resources[0].Status != "failed" || !strings.Contains(result.Resources[0].Detail, "$HOME is not defined") {
		t.Fatalf("home failure: %+v", result)
	}
	if !strings.Contains(progress.String(), "$HOME is not defined") {
		t.Fatalf("no skill result line: %q", progress.String())
	}
}

func TestInstallSkillsLeavesLinkedSkillAlone(t *testing.T) {
	home, managed := t.TempDir(), t.TempDir()
	file := filepath.Join(managed, "SKILL.md")
	if err := os.WriteFile(file, []byte("managed"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(home, ".claude", "skills"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(managed, filepath.Join(home, ".claude", "skills", "pug")); err != nil {
		t.Skip(err)
	}
	results := installSkills(home, false)
	data, err := os.ReadFile(file)
	if err != nil || string(data) != "managed" || len(results) != 1 || results[0].Status != "ready" {
		t.Fatalf("linked skill changed: %q, %v, %+v", data, err, results)
	}
}

func TestRulePackSetup(t *testing.T) {
	for _, tc := range []struct {
		name           string
		check, present bool
		checkout       bool
		gitMissing     bool
		status         string
		version        string
	}{
		{name: "installs the pinned commit", status: "installed", version: rules.DefaultCommit[:12]},
		{name: "keeps an installed checkout", present: true, checkout: true, status: "ready", version: rules.DefaultCommit[:12]},
		{name: "keeps a pack without git", present: true, gitMissing: true, status: "ready"},
		{name: "check finds it missing", check: true, status: "missing"},
		{name: "git unavailable", gitMissing: true, status: "failed"},
		{name: "git unavailable for a checkout", present: true, checkout: true, gitMissing: true, status: "failed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home := t.TempDir()
			dir := rules.Dir(home, rules.DefaultPack)
			if tc.present {
				if err := os.MkdirAll(dir, 0o700); err != nil {
					t.Fatal(err)
				}
			}
			if tc.checkout {
				if err := os.Mkdir(filepath.Join(dir, ".git"), 0o700); err != nil {
					t.Fatal(err)
				}
			}
			e := engine{
				home:   home,
				lookup: func(name string) (string, error) { return name, nil },
				run: func(_ context.Context, invocation runner.Invocation) runner.Result {
					switch {
					case invocation.Program == "opengrep":
						return runner.Result{Err: errors.New("broken executable"), ExitCode: 1}
					case invocation.Program != "git":
						return runner.Result{Stdout: []byte("1.0")}
					case tc.gitMissing:
						return runner.Result{Err: exec.ErrNotFound, ExitCode: -1}
					case slices.Contains(invocation.Args, "clone"):
						if tc.check || tc.present {
							t.Error("cloned rules without need")
						}
						if err := os.Mkdir(invocation.Args[len(invocation.Args)-1], 0o700); err != nil {
							t.Error(err)
						}
					}
					return runner.Result{Stdout: []byte(rules.DefaultCommit)}
				},
			}
			var progress bytes.Buffer
			result := e.setup(t.Context(), Options{CheckOnly: tc.check, RulePack: true, Tools: []string{"opengrep", "gitleaks"}, Timeout: time.Minute}, &progress)
			if len(result.Resources) != 1 {
				t.Fatalf("resources: %+v", result.Resources)
			}
			pack := result.Resources[0]
			if pack.Name != "opengrep-rules" || pack.Status != tc.status || pack.Version != tc.version || pack.OK() == (pack.Detail != "") {
				t.Fatalf("rule pack: %+v", pack)
			}
			if !strings.Contains(progress.String(), "opengrep-rules") {
				t.Fatalf("no rule pack result line: %q", progress.String())
			}
		})
	}
}

func TestForScan(t *testing.T) {
	for _, tc := range []struct {
		name         string
		checks       []string
		defaultRules bool
		want         Options
	}{
		{name: "repository defaults", checks: scanner.RepositoryChecks, defaultRules: true, want: Options{Tools: []string{"opengrep", "gitleaks", "trivy", "actionlint"}, Database: true, RulePack: true}},
		{name: "chosen rules", checks: []string{"source"}, want: Options{Tools: []string{"opengrep"}}},
		{name: "default rules without source", checks: []string{"secrets"}, defaultRules: true, want: Options{Tools: []string{"gitleaks"}}},
		{name: "infra needs no database", checks: []string{"infra"}, defaultRules: true, want: Options{Tools: []string{"trivy"}}},
		{name: "trivy once", checks: []string{"infra", "dependencies"}, want: Options{Tools: []string{"trivy"}, Database: true}},
		{name: "image", checks: []string{"image"}, defaultRules: true, want: Options{Tools: []string{"trivy"}, Database: true}},
		{name: "ZAP alone", checks: []string{"zap"}, defaultRules: true, want: Options{Tools: []string{}, WithZAP: true}},
		{name: "application defaults", checks: []string{"api", "exposure"}, defaultRules: true, want: Options{Tools: []string{"schemathesis", "nuclei"}}},
		{name: "ports", checks: []string{"ports"}, defaultRules: true, want: Options{Tools: []string{"naabu"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.want.ZAPImage, tc.want.Timeout = tools.ZAPImage, DefaultTimeout
			got := ForScan(tc.checks, tc.defaultRules, tools.ZAPImage)
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("got %+v, want %+v", got, tc.want)
			}
			if err := Validate(got); err != nil {
				t.Fatal(err)
			}
		})
	}
}
