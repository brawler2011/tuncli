package main

import (
	"fmt"
	"os"

	"github.com/brawler2011/tuncli/cmd"
)

var version = "dev"

func main() {
	if err := cmd.Execute(version); err != nil {
		fmt.Fprintln(os.Stderr, "tuncli:", err)
		os.Exit(1)
	}
}
