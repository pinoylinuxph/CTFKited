package cli

import (
	"io"

	"github.com/pinoylinuxph/ctfkited/internal/core"
	"github.com/spf13/cobra"
)

const executableName = "ctfkited"

// Execute constructs the root command and runs it with explicit process streams.
func Execute(args []string, stdout, stderr io.Writer, build BuildInfo) error {
	root := NewRootCommand(build)
	root.SetArgs(args)
	root.SetOut(stdout)
	root.SetErr(stderr)

	return normalizeCommandError(root.Execute())
}

// NewRootCommand returns the bounded root command available during P01-U002.
func NewRootCommand(build BuildInfo) *cobra.Command {
	root := &cobra.Command{
		Use:           executableName,
		Short:         "Evidence-driven CTF analysis toolkit",
		SilenceErrors: true,
		SilenceUsage:  true,
		Version:       build.displayVersion(),
		Args: func(command *cobra.Command, args []string) error {
			if err := cobra.NoArgs(command, args); err != nil {
				return core.NewError(core.InvalidInput, "validate arguments", "invalid command usage", err, false)
			}
			return nil
		},
		RunE: func(command *cobra.Command, _ []string) error {
			return command.Help()
		},
	}

	root.CompletionOptions.DisableDefaultCmd = true
	root.SetVersionTemplate("{{.DisplayName}} {{.Version}}\n")
	root.AddCommand(newVersionCommand(build))

	return root
}
