package cli

import (
	"io"

	"github.com/spf13/cobra"
)

const executableName = "ctfkited"

// Execute constructs the root command and runs it with explicit process streams.
func Execute(args []string, stdout, stderr io.Writer, build BuildInfo) error {
	root := NewRootCommand(build)
	root.SetArgs(args)
	root.SetOut(stdout)
	root.SetErr(stderr)

	return root.Execute()
}

// NewRootCommand returns the bounded root command available during P01-U002.
func NewRootCommand(build BuildInfo) *cobra.Command {
	root := &cobra.Command{
		Use:           executableName,
		Short:         "Evidence-driven CTF analysis toolkit",
		SilenceErrors: true,
		SilenceUsage:  true,
		Version:       build.displayVersion(),
		Args:          cobra.NoArgs,
		RunE: func(command *cobra.Command, _ []string) error {
			return command.Help()
		},
	}

	root.CompletionOptions.DisableDefaultCmd = true
	root.SetVersionTemplate("{{.DisplayName}} {{.Version}}\n")
	root.AddCommand(newVersionCommand(build))

	return root
}
