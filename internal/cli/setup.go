package cli

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/spf13/cobra"

	"github.com/josh-billington/pug/internal/setup"
	"github.com/josh-billington/pug/internal/tools"
)

func setupCommand() *cobra.Command {
	var options setup.Options
	var format string
	var all, repo bool
	cmd := &cobra.Command{
		Use: "setup", Short: "Check scanners and install missing tools",
		Long: "Install the scanners pug scan needs into ~/.local/share/pug and fetch the vulnerability database.\nWorking scanners are kept. Setup uses pinned releases. It does not use sudo or change shell profiles.\nSet PUG_HOME to an absolute path to use another directory.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if repo && (all || cmd.Flags().Changed("tools")) {
				return usageError("--repo cannot be combined with --all or --tools")
			}
			if all {
				if cmd.Flags().Changed("tools") {
					return usageError("--all and --tools cannot be combined")
				}
				options.Tools = setup.NativeTools
			}
			if format != "text" && format != "json" {
				return usageError("format must be text or json")
			}
			if len(options.Tools) == 0 {
				return usageError("select at least one tool")
			}
			options.Database = slices.Contains(options.Tools, "trivy")
			options.RulePack = slices.Contains(options.Tools, "opengrep")
			if err := setup.Validate(options); err != nil {
				return usageError("%v", err)
			}
			if format == "text" {
				fmt.Fprintln(cmd.OutOrStdout(), "Pug setup")
				fmt.Fprintln(cmd.OutOrStdout())
				if options.CheckOnly {
					fmt.Fprintln(cmd.OutOrStdout(), "Checking tools without installing anything.")
				} else {
					fmt.Fprintln(cmd.OutOrStdout(), "Checking tools and installing missing scanners.")
				}
			}
			result, err := setup.Run(cmd.Context(), options, cmd.ErrOrStderr())
			if err != nil {
				return err
			}
			if format == "json" {
				err = json.NewEncoder(cmd.OutOrStdout()).Encode(result)
			} else {
				fmt.Fprintf(cmd.OutOrStdout(), "\nTools directory: %s/bin\n", result.Home)
				unready := []string{}
				for _, resource := range result.Resources {
					fmt.Fprintf(cmd.OutOrStdout(), "%s: %s\n", resource.Name, strings.TrimSpace(resource.Status+" "+resource.Path))
					if resource.Detail != "" {
						fmt.Fprintf(cmd.OutOrStdout(), "  %s\n", resource.Detail)
					}
					if !resource.OK() {
						unready = append(unready, resource.Name)
					}
				}
				if result.ZAP != nil {
					fmt.Fprintf(cmd.OutOrStdout(), "ZAP: %s\n", result.ZAP.Status)
					if result.ZAP.Detail != "" {
						fmt.Fprintf(cmd.OutOrStdout(), "  %s\n", result.ZAP.Detail)
					}
				}
				if result.Ready {
					fmt.Fprintln(cmd.OutOrStdout(), "\nSelected scanners are ready.")
				}
				if len(unready) > 0 {
					fmt.Fprintf(cmd.OutOrStdout(), "Not ready: %s. See the details above.\n", strings.Join(unready, ", "))
				}
				_, err = fmt.Fprintf(cmd.OutOrStdout(), "\nNext: %s\n", result.NextStep)
			}
			if err != nil {
				return err
			}
			if cmd.Context().Err() != nil {
				return &exitError{code: 130, message: "setup cancelled. Rerun pug setup to continue"}
			}
			if !result.Ready {
				return &exitError{code: 3, message: "setup is incomplete"}
			}
			return nil
		},
	}
	flags := cmd.Flags()
	flags.BoolVar(&options.CheckOnly, "check", false, "Check tools without downloading or installing")
	flags.BoolVar(&repo, "repo", false, "Select the repository scanners, which is now the default")
	flags.BoolVar(&all, "all", false, "Also install the application scanners, nuclei and schemathesis")
	flags.StringSliceVar(&options.Tools, "tools", setup.RepositoryTools, "Scanners to check and install if missing; also: nuclei,schemathesis,trufflehog,naabu")
	flags.BoolVar(&options.WithSkill, "skill", false, "Also install the pug skill for Claude Code, Codex, and Cursor, where found")
	flags.BoolVar(&options.WithZAP, "with-zap", false, "Also pull the pinned ZAP image. Requires Docker")
	flags.StringVar(&options.ZAPImage, "zap-image", tools.ZAPImage, "Digest-pinned ZAP image to pull if missing")
	flags.DurationVar(&options.Timeout, "timeout", setup.DefaultTimeout, "Timeout per tool installation")
	flags.StringVar(&format, "format", "text", "Output format: text or json. Progress goes to stderr")
	return cmd
}
