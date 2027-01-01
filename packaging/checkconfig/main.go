// Command checkconfig fails when the settings file given to it has mistakes.
// The package build uses it on the example that goes into the .deb.
package main

import (
	"fmt"
	"os"

	"github.com/Yescrypt/serverqalqon/internal/config"
)

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: checkconfig FILE")
		os.Exit(2)
	}
	if _, err := config.Load(os.Args[1]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
