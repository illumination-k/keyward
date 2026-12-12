// Command keyward audits and cleans up credentials that developer CLIs
// (gh, aws, kubectl, ssh, az, gcloud) leave on the local machine.
package main

import (
	"fmt"
	"os"
)

// version is overwritten at release time via -ldflags "-X main.version=...".
var version = "dev"

func main() {
	if len(os.Args) > 1 && os.Args[1] == "version" {
		fmt.Println(version)
		return
	}
	fmt.Fprintln(os.Stderr, "keyward: not implemented yet")
	os.Exit(1)
}
