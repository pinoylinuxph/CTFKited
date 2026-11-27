package cli

import (
	"fmt"

	"github.com/spf13/cobra"
)

// BuildInfo contains build metadata available to the command layer.
type BuildInfo struct {
	Version string
}

func (build BuildInfo) displayVersion() string {
	if build.Version == "" {
		return "devel"
	}

	return build.Version
}

func newVersionCommand(build BuildInfo) *cobra.Command {
	return &cobra.Command{
		Use:           "version",
		Short:         "Print version information",
		Args:          cobra.NoArgs,
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE: func(command *cobra.Command, _ []string) error {
			_, err := fmt.Fprintf(command.OutOrStdout(), "%s %s\n", executableName, build.displayVersion())
			return err
		},
	}
}
