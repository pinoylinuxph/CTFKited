package main

import (
	"fmt"
	"io"
	"os"

	"github.com/pinoylinuxph/ctfkited/internal/cli"
)

// version is replaced by an authorized release build when build metadata exists.
var version = "devel"

func main() {
	code := run(os.Args[1:], os.Stdout, os.Stderr, cli.BuildInfo{Version: version})
	if code != 0 {
		os.Exit(code)
	}
}

func run(args []string, stdout, stderr io.Writer, build cli.BuildInfo) int {
	return renderError(stderr, cli.Execute(args, stdout, stderr, build))
}

func renderError(stderr io.Writer, err error) int {
	if err == nil {
		return 0
	}
	_, _ = fmt.Fprintf(stderr, "ctfkited: %s\n", cli.SafeMessage(err))
	return cli.ExitCode(err)
}
