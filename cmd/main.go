// Command cmd preserves the original go-yara command path.
package main

import "github.com/cawalch/go-yara/internal/cli"

var version string

func main() {
	cli.Main(version)
}
