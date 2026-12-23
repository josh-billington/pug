package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/josh-billington/pug/internal/report"
	"github.com/josh-billington/pug/internal/rules"
	"github.com/josh-billington/pug/internal/runner"
	"github.com/josh-billington/pug/internal/sandbox"
	"github.com/josh-billington/pug/internal/scanner"
	"github.com/josh-billington/pug/internal/setup"
	"github.com/josh-billington/pug/internal/tools"
)

type exitError struct {
	code    int
	message string
}

func (e *exitError) Error() string { return e.message }

func Execute(ctx context.Context, args []string, stdout, stderr io.Writer, version string) int {
	root := newRoot(version)
	root.SetArgs(args)
	root.SetOut(stdout)
	root.SetErr(stderr)
	err := root.ExecuteContext(ctx)
	if err == nil {
		return 0
	}
	var exit *exitError
	if errors.As(err, &exit) {
		if exit.message != "" {
			fmt.Fprintln(stderr, "pug:", exit.message)
		}
		return exit.code
	}
	fmt.Fprintln(stderr, "pug:", err)
	if ctx.Err() != nil {
		return 130
	}
	return 1
}

func usageError(format string, args ...any) error {
	return &exitError{code: 2, message: fmt.Sprintf(format, args...)}
}

func newRoot(version string) *cobra.Command {
	root := &cobra.Command{
		Use: "pug", Short: "Security evidence for coding agents", Version: version,
		SilenceUsage: true, SilenceErrors: true,
		Example: "  pug setup\n  pug scan -o pug-report.json",
	}
	root.SetFlagErrorFunc(func(_ *cobra.Command, err error) error { return usageError("%v", err) })
	root.AddCommand(scanCommand("scan", "repo", version))
	root.AddCommand(scanCommand("image", "image", version))
	root.AddCommand(scanCommand("app", "app", version))
	root.AddCommand(scanCommand("net", "net", version))
	root.AddCommand(doctorCommand())
	root.AddCommand(setupCommand())
	root.AddCommand(rulesCommand())
	root.AddCommand(diffCommand())
	root.AddCommand(sandboxCommand(version))
	usageArgs(root)
	return root
}

func usageArgs(cmd *cobra.Command) {
	if validate := cmd.Args; validate != nil {
		cmd.Args = func(c *cobra.Command, args []string) error {
			err := validate(c, args)
			var exit *exitError
			if err == nil || errors.As(err, &exit) {
				return err
			}
			return usageError("%v", err)
		}
	}
	for _, child := range cmd.Commands() {
		usageArgs(child)
	}
}

func scanCommand(name, kind, version string) *cobra.Command {
	options := scanner.Options{Kind: kind, Version: version}
	var format, output, failOn string
	formats := []string{"json", "text"}
	if kind == "repo" {
		formats = append(formats, "sarif")
	}
	var ruleValues []string
	var active, prepare bool
	cmd := &cobra.Command{
		Use: name + " TARGET", Short: map[string]string{
			"repo": "Scan a local working tree", "image": "Scan a digest-pinned container image",
			"app": "Actively test an application you are authorized to test",
			"net": "Scan TCP ports on one IP address you are authorized to test",
		}[kind],
		Args: func(_ *cobra.Command, args []string) error {
			if kind == "repo" {
				if len(args) > 1 {
					return usageError("scan accepts at most one directory")
				}
				return nil
			}
			if len(args) != 1 {
				return usageError("%s requires exactly one target", name)
			}
			return nil
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			options.Target = "."
			if len(args) > 0 {
				options.Target = args[0]
			}
			if err := checkFormat(format, formats...); err != nil {
				return err
			}
			if !validThreshold(failOn) {
				return usageError("fail-on must be info, low, medium, high, critical, or none")
			}
			if kind == "app" && !active {
				return usageError("app tests send active requests; explicitly pass --allow-active for an authorized test target")
			}
			if kind == "repo" {
				specs, err := rules.ParseSpecs(ruleValues)
				if err != nil {
					return usageError("%v", err)
				}
				options.Rules = specs
			}
			if kind == "net" && !active {
				return usageError("net scans open TCP connections; explicitly pass --allow-active for an address you are authorized to scan")
			}
			if err := scanner.Validate(&options); err != nil {
				return usageError("%v", err)
			}
			if prepare {
				needs := setup.ForScan(options.Checks, len(options.Rules) == 0, options.ZAPImage)
				if err := setup.Validate(needs); err != nil {
					return usageError("%v", err)
				}
				if _, err := setup.Run(cmd.Context(), needs, cmd.ErrOrStderr()); err != nil {
					return err
				}
			}
			if slices.Contains(options.Checks, "source") {
				source, err := scanner.ResolveSource(options.Rules)
				if err != nil {
					return usageError("%v", err)
				}
				options.Source = source
			}
			r := scanner.Scan(cmd.Context(), options, runner.Local{})
			if output != "" {
				if err := report.Save(output, r, format); err != nil {
					return err
				}
			}
			if err := report.Write(cmd.OutOrStdout(), r, format); err != nil {
				return fmt.Errorf("write output: %w", err)
			}
			if cmd.Context().Err() != nil {
				return &exitError{code: 130, message: "scan cancelled; partial report emitted"}
			}
			if !r.Complete {
				return &exitError{code: 3, message: "requested scan coverage is incomplete" + missingHint(r)}
			}
			if failOn != "none" && r.HasFindings(failOn) {
				return &exitError{code: 1, message: "findings meet the configured severity threshold"}
			}
			return nil
		},
	}
	flags := cmd.Flags()
	flags.StringVarP(&format, "format", "f", "json", "Report format: "+strings.Join(formats, ", "))
	flags.StringVarP(&output, "output", "o", "", "Also atomically save the report to this file (mode 0600)")
	failOnDefault := "high"
	if kind == "net" {
		failOnDefault = "medium"
	}
	flags.StringVar(&failOn, "fail-on", failOnDefault, "Minimum finding severity that fails the command, or none")
	flags.DurationVar(&options.Timeout, "timeout", 5*time.Minute, "Timeout per scanner, including version lookup")
	flags.BoolVar(&prepare, "setup", false, "Install what the selected checks need before scanning")
	switch kind {
	case "repo":
		cmd.Use = "scan [DIR]"
		flags.StringSliceVarP(&options.Checks, "checks", "c", scanner.RepositoryChecks, "Checks: source,secrets,dependencies,actions,infra; opt-in: secrets-history")
		flags.StringSliceVar(&ruleValues, "rules", nil, "Source rules, repeated or comma-separated (default: opengrep:security if installed, else starter): starter, NAME[:PROFILE], a local .yml file, or DIR[:PROFILE]")
	case "image":
		options.Checks = []string{"image"}
	case "app":
		flags.StringSliceVar(&options.Checks, "checks", []string{"api", "exposure"}, "Checks: api,exposure,zap")
		flags.BoolVar(&active, "allow-active", false, "Confirm authorization to send active test requests")
		flags.StringVar(&options.Schema, "schema", "", "Reviewed local OpenAPI schema for Schemathesis")
		flags.StringVar(&options.Templates, "templates", "", "Reviewed local HTTP Nuclei templates")
		flags.StringVar(&options.ZAPImage, "zap-image", tools.ZAPImage, "Locally installed ZAP Docker image pinned by digest")
	case "net":
		options.Checks = []string{"ports"}
		flags.BoolVar(&active, "allow-active", false, "Confirm authorization to scan this address")
		flags.StringVar(&options.Ports, "ports", "", "TCP ports to scan, such as 1-1024 or 22,80,443")
		flags.IntSliceVar(&options.Expect, "expect", nil, "TCP ports that should be open; at least one must answer")
	}
	return cmd
}

func checkFormat(format string, formats ...string) error {
	if !slices.Contains(formats, format) {
		return usageError("format must be %s", strings.Join(formats, ", "))
	}
	return nil
}

func missingHint(r report.Report) string {
	checks := []string{}
	for _, check := range r.Checks {
		if check.Status == "unavailable" {
			checks = append(checks, check.Name)
		}
	}
	names := setup.ToolsFor(checks)
	if len(names) == 0 {
		return ""
	}
	list := strings.Join(names, ",")
	return "; missing " + list + ". Run pug setup --tools " + list + ", or rerun this command with --setup"
}

func validThreshold(value string) bool {
	switch value {
	case "info", "low", "medium", "high", "critical", "none":
		return true
	default:
		return false
	}
}

func doctorCommand() *cobra.Command {
	return &cobra.Command{
		Use: "doctor", Short: "List scanner availability without running scans", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			type dependency struct {
				Tool      string `json:"tool"`
				Path      string `json:"path,omitempty"`
				Available bool   `json:"available"`
			}
			toolNames := map[string]bool{"git": true}
			for _, name := range scanner.Tools {
				toolNames[name] = true
			}
			names := make([]string, 0, len(toolNames))
			for name := range toolNames {
				names = append(names, name)
			}
			slices.Sort(names)
			items := []dependency{}
			for _, name := range names {
				path, err := tools.LookPath(name)
				items = append(items, dependency{Tool: name, Path: path, Available: err == nil})
			}
			return json.NewEncoder(cmd.OutOrStdout()).Encode(items)
		},
	}
}

func diffCommand() *cobra.Command {
	return &cobra.Command{
		Use: "diff BEFORE.json AFTER.json", Short: "Compare findings without treating failed scans as fixes", Args: cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			before, err := report.Load(args[0])
			if err != nil {
				return err
			}
			after, err := report.Load(args[1])
			if err != nil {
				return err
			}
			comparison, err := report.Compare(before, after)
			if err != nil {
				return err
			}
			enc := json.NewEncoder(cmd.OutOrStdout())
			enc.SetIndent("", "  ")
			return enc.Encode(comparison)
		},
	}
}

func sandboxCommand(version string) *cobra.Command {
	var options sandbox.Options
	var format, output string
	cmd := &cobra.Command{
		Use: "sandbox [flags] -- COMMAND [ARG...]", Short: "Run an agent and optional app in a disposable offline container",
		Args: cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if cmd.ArgsLenAtDash() != 0 {
				return usageError("sandbox command must follow --")
			}
			if err := checkFormat(format, "json", "text"); err != nil {
				return err
			}
			options.Command = args
			if err := sandbox.Validate(&options); err != nil {
				return usageError("%v", err)
			}
			r, err := sandbox.Run(cmd.Context(), options, runner.Local{}, version)
			if err != nil {
				return err
			}
			if output != "" {
				if err := report.Save(output, r, format); err != nil {
					return err
				}
			}
			if err := report.Write(cmd.OutOrStdout(), r, format); err != nil {
				return err
			}
			if cmd.Context().Err() != nil {
				return &exitError{code: 130, message: "sandbox cancelled"}
			}
			if !r.Complete {
				return &exitError{code: 3, message: "sandbox run incomplete"}
			}
			return nil
		},
	}
	flags := cmd.Flags()
	flags.StringVar(&options.Repo, "repo", ".", "Clean Git checkout to snapshot (tracked regular files only)")
	flags.StringVar(&options.Image, "image", "", "Locally installed image pinned as name@sha256:digest")
	flags.StringVar(&options.AppJSON, "app-command", "", "Optional app argv as a JSON array, started beside the agent")
	flags.DurationVar(&options.Timeout, "timeout", 2*time.Minute, "Maximum container runtime")
	flags.StringVar(&format, "format", "json", "Report format: json or text")
	flags.StringVar(&output, "output", "", "Also atomically save the sandbox evidence report")
	return cmd
}
