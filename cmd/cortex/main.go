package main

import (
	"os"

	"github.com/danny/agent-cortex/internal/cli"
)

func main() {
	os.Exit(cli.Execute())
}
