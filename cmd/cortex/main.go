package main

import (
	"os"

	"github.com/The-darknova/agent-cortex/internal/cli"
)

func main() {
	os.Exit(cli.Execute())
}
