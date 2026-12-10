// Command go-yara compiles YARA rules and scans files.
package main

import "github.com/cawalch/go-yara/internal/cli"

var version string

func main() {
	cli.Main(version)
}
