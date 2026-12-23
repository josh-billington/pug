package setup

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/josh-billington/pug/internal/rules"
	"github.com/josh-billington/pug/internal/runner"
	"github.com/josh-billington/pug/internal/scanner"
	"github.com/josh-billington/pug/internal/tools"
)

var NativeTools = []string{"gitleaks", "actionlint", "opengrep", "trivy", "nuclei", "schemathesis"}

var RepositoryTools = []string{"gitleaks", "actionlint", "opengrep", "trivy"}

var OptionalTools = []string{"trufflehog", "naabu"}

const DefaultTimeout = 10 * time.Minute

type Options struct {
	Tools     []string
	Database  bool
	RulePack  bool
	WithZAP   bool
	WithSkill bool
	CheckOnly bool
	ZAPImage  string
	Timeout   time.Duration
}

func ForScan(checks []string, defaultRules bool, zapImage string) Options {
	return Options{
		Tools:    ToolsFor(checks),
		Database: slices.Contains(checks, "dependencies") || slices.Contains(checks, "image"),
		RulePack: slices.Contains(checks, "source") && defaultRules,
		WithZAP:  slices.Contains(checks, "zap"),
		ZAPImage: zapImage,
		Timeout:  DefaultTimeout,
	}
}

func ToolsFor(checks []string) []string {
	names := []string{}
	for _, check := range checks {
		if name := scanner.Tools[check]; Supported(name) && !slices.Contains(names, name) {
			names = append(names, name)
		}
	}
	return names
}

type Tool struct {
	Name    string `json:"name"`
	Status  string `json:"status"`
	Path    string `json:"path,omitempty"`
	Version string `json:"version,omitempty"`
	Detail  string `json:"detail,omitempty"`
}

func (t Tool) OK() bool { return t.Status == "ready" || t.Status == "installed" }

type Result struct {
	Ready     bool   `json:"ready"`
	Home      string `json:"home"`
	Tools     []Tool `json:"tools"`
	Resources []Tool `json:"resources,omitempty"`
	Docker    Tool   `json:"docker"`
	Git       Tool   `json:"git"`
	ZAP       *Tool  `json:"zap,omitempty"`
	NextStep  string `json:"next_step"`
}

func (r Result) ready() bool {
	for _, tool := range r.Tools {
		if !tool.OK() {
			return false
		}
	}
	return r.ZAP == nil || r.ZAP.OK()
}

func Validate(options Options) error {
	if options.Timeout <= 0 || options.Timeout > time.Hour {
		return fmt.Errorf("setup timeout must be greater than zero and at most 1h")
	}
	if len(options.Tools) == 0 && !options.Database && !options.RulePack && !options.WithZAP && !options.WithSkill {
		return fmt.Errorf("select at least one tool")
	}
	seen := map[string]bool{}
	for _, name := range options.Tools {
		if !Supported(name) || seen[name] {
			return fmt.Errorf("unknown or repeated tool %q", name)
		}
		seen[name] = true
	}
	if options.Database && !seen["trivy"] {
		return fmt.Errorf("the vulnerability database requires trivy")
	}
	if options.WithZAP && !scanner.ValidImage(options.ZAPImage) {
		return fmt.Errorf("ZAP image must be pinned by sha256 digest")
	}
	return nil
}

func Supported(name string) bool {
	return slices.Contains(NativeTools, name) || slices.Contains(OptionalTools, name)
}

type runFunc func(context.Context, runner.Invocation) runner.Result

func (f runFunc) Run(ctx context.Context, invocation runner.Invocation) runner.Result {
	return f(ctx, invocation)
}

type engine struct {
	home     string
	platform string
	userHome func() (string, error)
	lookup   func(string) (string, error)
	run      runFunc
	install  func(context.Context, string) (string, error)
}

func Run(ctx context.Context, options Options, progress io.Writer) (Result, error) {
	if err := Validate(options); err != nil {
		return Result{}, err
	}
	home, err := tools.Home()
	if err != nil {
		return Result{}, err
	}
	e := engine{home: home, platform: currentPlatform(), userHome: os.UserHomeDir, lookup: tools.LookPath, run: (runner.Local{}).Run}
	e.install = e.installTool
	return e.setup(ctx, options, progress), nil
}

const cancelled = "setup cancelled"

type progressLog struct {
	mu sync.Mutex
	w  io.Writer
}

func (p *progressLog) printf(format string, args ...any) {
	p.mu.Lock()
	defer p.mu.Unlock()
	fmt.Fprintf(p.w, format, args...)
}

func (p *progressLog) tool(tool Tool) {
	line := fmt.Sprintf("  %-18s %s", tool.Name, tool.Status)
	if tool.Version != "" {
		line += "  " + tool.Version
	}
	if tool.Detail != "" {
		line += "  " + tool.Detail
	}
	p.printf("%s\n", line)
}

func (e engine) setup(ctx context.Context, options Options, output io.Writer) Result {
	result := Result{Home: e.home, Tools: make([]Tool, len(options.Tools)), NextStep: nextStep(options)}
	progress := &progressLog{w: output}
	var group sync.WaitGroup
	finished := map[string]chan struct{}{}
	for index, name := range options.Tools {
		done := make(chan struct{})
		finished[name] = done
		group.Go(func() {
			defer close(done)
			result.Tools[index] = e.tool(ctx, options, name, progress)
		})
	}
	steps := []func() []Tool{}
	if options.Database && !options.CheckOnly {
		steps = append(steps, func() []Tool {
			<-finished["trivy"]
			trivy := result.Tools[slices.Index(options.Tools, "trivy")]
			if !trivy.OK() {
				return nil
			}
			return []Tool{e.database(ctx, options, trivy.Path, progress)}
		})
	}
	if options.RulePack {
		steps = append(steps, func() []Tool { return []Tool{e.rulePack(ctx, options, progress)} })
	}
	if options.WithSkill {
		steps = append(steps, func() []Tool { return e.skills(ctx, options, progress) })
	}
	resources := make([][]Tool, len(steps))
	for index, step := range steps {
		group.Go(func() { resources[index] = step() })
	}
	group.Wait()
	result.Resources = slices.Concat(resources...)
	result.Docker = e.prerequisite(ctx, "docker", []string{"info", "--format", "{{.ServerVersion}}"}, "Install Docker and start its daemon for ZAP or sandbox commands.")
	result.Git = e.prerequisite(ctx, "git", []string{"--version"}, "Install Git to use the sandbox.")
	if options.WithZAP {
		zap := e.zap(ctx, options, result.Docker, progress)
		result.ZAP = &zap
	}
	result.Ready = result.ready()
	if !result.Ready {
		result.NextStep = "Check the tool errors above, then rerun pug setup."
	}
	return result
}

func (e engine) tool(ctx context.Context, options Options, name string, progress *progressLog) (tool Tool) {
	tool = Tool{Name: name, Status: "failed"}
	defer func() { progress.tool(tool) }()
	if ctx.Err() != nil {
		tool.Detail = cancelled
		return tool
	}
	ctx, cancel := context.WithTimeout(ctx, options.Timeout)
	defer cancel()
	status := "ready"
	binary, err := e.lookup(name)
	if errors.Is(err, exec.ErrNotFound) {
		if options.CheckOnly {
			tool.Status, tool.Detail = "missing", "run pug setup --tools "+name+" to install it"
			return tool
		}
		progress.printf("Installing %s...\n", name)
		status = "installed"
		binary, err = e.install(ctx, name)
	}
	if err == nil {
		tool.Path = binary
		tool.Version, err = e.version(ctx, name, binary)
	}
	if err != nil {
		tool.Detail = tools.Summarize(err.Error(), detailLimit)
		return tool
	}
	tool.Status = status
	return tool
}

func (e engine) database(ctx context.Context, options Options, trivy string, progress *progressLog) (tool Tool) {
	tool = Tool{Name: "trivy-db", Status: "failed"}
	defer func() { progress.tool(tool) }()
	ctx, cancel := context.WithTimeout(ctx, options.Timeout)
	defer cancel()
	progress.printf("Fetching trivy's vulnerability database (about 2 GB on disk)...\n")
	r := e.run(ctx, runner.Invocation{Program: trivy, Args: []string{"image", "--download-db-only", "--no-progress"}})
	if r.Err != nil {
		tool.Detail = tools.Summarize(fmt.Sprintf("download failed: %v; %s", r.Err, r.Stderr), detailLimit)
		return tool
	}
	tool.Status = "ready"
	return tool
}

func (e engine) rulePack(ctx context.Context, options Options, progress *progressLog) (tool Tool) {
	tool = Tool{Name: "opengrep-rules", Status: "failed"}
	defer func() { progress.tool(tool) }()
	if ctx.Err() != nil {
		tool.Detail = cancelled
		return tool
	}
	ctx, cancel := context.WithTimeout(ctx, options.Timeout)
	defer cancel()
	dir := rules.Dir(e.home, rules.DefaultPack)
	status, commit := "ready", ""
	present, err := rules.Installed(e.home, rules.DefaultPack)
	switch {
	case err != nil:
	case present:
		commit, err = rules.Commit(ctx, e.run, dir)
	case options.CheckOnly:
		tool.Status, tool.Detail = "missing", "run pug setup to install the opengrep rules"
		return tool
	default:
		progress.printf("Installing the opengrep rules...\n")
		status = "installed"
		var spec rules.InstallSpec
		spec, err = rules.ParseInstallSpec(rules.DefaultPack + "@" + rules.DefaultCommit)
		if err == nil {
			commit, err = rules.Install(ctx, e.run, e.home, spec)
		}
	}
	if err != nil {
		tool.Detail = tools.Summarize(err.Error(), detailLimit)
		return tool
	}
	tool.Status, tool.Path, tool.Version = status, dir, commit[:min(12, len(commit))]
	return tool
}

func (e engine) zap(ctx context.Context, options Options, docker Tool, progress *progressLog) (tool Tool) {
	tool = Tool{Name: "zap", Status: "missing", Path: options.ZAPImage}
	defer func() { progress.tool(tool) }()
	if !docker.OK() {
		tool.Detail = "Start Docker, then rerun pug setup --with-zap."
		return tool
	}
	ctx, cancel := context.WithTimeout(ctx, options.Timeout)
	defer cancel()
	inspect := runner.Invocation{Program: "docker", Args: []string{"image", "inspect", options.ZAPImage}}
	r := e.run(ctx, inspect)
	if r.Err != nil && !options.CheckOnly && ctx.Err() == nil {
		progress.printf("Pulling pinned ZAP image...\n")
		r = e.run(ctx, runner.Invocation{Program: "docker", Args: []string{"pull", options.ZAPImage}})
		if r.Err == nil {
			r = e.run(ctx, inspect)
		}
	}
	if r.Err != nil {
		tool.Detail = "ZAP image unavailable. Check Docker and registry access, then rerun pug setup --with-zap."
		return tool
	}
	tool.Status = "ready"
	return tool
}

func nextStep(options Options) string {
	available := map[string]bool{}
	for _, name := range options.Tools {
		available[name] = true
	}
	checks, defaults := []string{}, 0
	for _, check := range append(slices.Clone(scanner.RepositoryChecks), scanner.OptionalRepositoryChecks...) {
		if available[scanner.Tools[check]] {
			checks = append(checks, check)
			if slices.Contains(scanner.RepositoryChecks, check) {
				defaults++
			}
		}
	}
	if len(checks) > 0 {
		selection := ""
		if defaults != len(scanner.RepositoryChecks) {
			selection = " -c " + strings.Join(checks, ",")
		}
		return "pug scan" + selection + " -o pug-report.json"
	}
	checks = nil
	args := ""
	if available["schemathesis"] {
		checks = append(checks, "api")
		args += " --schema /path/to/openapi.json"
	}
	if available["nuclei"] {
		checks = append(checks, "exposure")
		args += " --templates /path/to/reviewed-templates"
	}
	if len(checks) == 0 {
		switch {
		case available["naabu"]:
			return "pug net 127.0.0.1 --ports 1-1024 --expect 22 --allow-active"
		case options.WithZAP:
			checks = append(checks, "zap")
		default:
			return "pug scan -o pug-report.json"
		}
	}
	return "pug app http://127.0.0.1:8000 --allow-active --checks " + strings.Join(checks, ",") + args
}

func (e engine) prerequisite(ctx context.Context, name string, args []string, hint string) Tool {
	tool := Tool{Name: name, Status: "missing", Detail: hint}
	binary, err := e.lookup(name)
	if err != nil {
		return tool
	}
	tool.Path = binary
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	r := e.run(ctx, runner.Invocation{Program: binary, Args: args})
	if r.Err != nil {
		tool.Status = "unavailable"
		return tool
	}
	tool.Status, tool.Version, tool.Detail = "ready", tools.Summarize(string(r.Stdout), detailLimit), ""
	return tool
}

func (e engine) version(ctx context.Context, name, binary string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	dir, err := os.MkdirTemp("", "pug-version-*")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(dir)
	r := e.run(ctx, runner.Invocation{Program: binary, Args: tools.VersionArgs(name), Env: tools.IsolatedEnv(name, dir)})
	if r.Err != nil {
		return "", fmt.Errorf("%s version check failed: %w", name, r.Err)
	}
	if line := tools.VersionLine(r.Stdout, r.Stderr); line != "" {
		return line, nil
	}
	return "", fmt.Errorf("%s returned no version information", name)
}

func currentPlatform() string {
	osName := runtime.GOOS
	if osName == "linux" {
		loaders, _ := filepath.Glob("/lib/ld-musl-*.so.1")
		glibcLoader := map[string]string{"amd64": "/lib64/ld-linux-x86-64.so.2", "arm64": "/lib/ld-linux-aarch64.so.1"}[runtime.GOARCH]
		if _, err := os.Stat(glibcLoader); err != nil && len(loaders) > 0 {
			osName = "linux-musl"
		}
	}
	return osName + "/" + runtime.GOARCH
}

func (e engine) installTool(ctx context.Context, name string) (string, error) {
	if strings.HasPrefix(e.platform, "linux-musl/") {
		return "", fmt.Errorf("automatic installation requires Linux with glibc. Use a Debian or Ubuntu VM, or install %s on PATH", name)
	}
	if name != "schemathesis" {
		return e.installBinary(ctx, name)
	}
	if err := os.MkdirAll(e.home, 0o700); err != nil {
		return "", err
	}
	uv, err := e.lookup("uv")
	if errors.Is(err, exec.ErrNotFound) {
		uv, err = e.installBinary(ctx, "uv")
	}
	if err != nil {
		return "", err
	}
	env := os.Environ()
	for key, value := range map[string]string{
		"UV_CACHE_DIR":          filepath.Join(e.home, "cache"),
		"UV_TOOL_DIR":           filepath.Join(e.home, "python-tools"),
		"UV_TOOL_BIN_DIR":       filepath.Join(e.home, "bin"),
		"UV_PYTHON_INSTALL_DIR": filepath.Join(e.home, "python"),
	} {
		prefix := key + "="
		filtered := []string{}
		for _, entry := range env {
			if !strings.HasPrefix(entry, prefix) {
				filtered = append(filtered, entry)
			}
		}
		env = append(filtered, prefix+value)
	}
	r := e.run(ctx, runner.Invocation{
		Program: uv, Args: []string{"--no-config", "--no-progress", "tool", "install", "--python", "3.12", "--managed-python", "schemathesis==4.33.2"},
		Env: env, Dir: e.home,
	})
	if r.Err != nil {
		return "", fmt.Errorf("Schemathesis installation failed: %w; %s", r.Err, tools.Summarize(string(r.Stderr), detailLimit))
	}
	return filepath.Join(e.home, "bin", "schemathesis"), nil
}

const detailLimit = 300
