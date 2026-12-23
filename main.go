// isec catches security issues locally: it runs every scanner that fits the project
// (gitleaks, SonarQube, Trivy, Grype, zizmor, govulncheck) and prints one report.
package main

import (
	"context"
	"os"
	"os/signal"

	"github.com/sunil-saini/isec/internal/cli"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	code := cli.Main(ctx, os.Args[1:])
	stop()
	os.Exit(code)
}
