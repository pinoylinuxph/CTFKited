package main

import (
	"fmt"
	"os"

	"github.com/pinoylinuxph/ctfkited/internal/cli"
)

// version is replaced by an authorized release build when build metadata exists.
var version = "devel"

func main() {
	err := cli.Execute(os.Args[1:], os.Stdout, os.Stderr, cli.BuildInfo{Version: version})
	if err == nil {
		return
	}

	_, _ = fmt.Fprintf(os.Stderr, "%s: %v\n", "ctfkited", err)
	os.Exit(2)
}
