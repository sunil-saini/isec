// Package cli is the isec command line: one file per command.
//
// A scan runs in this order: flags.go reads the options, scan.go picks the scanners and
// runs them side by side, image.go builds the Docker image they need, and report.go decides
// what blocks and prints the result.
package cli

import (
	"context"
	"fmt"
	"io"
	"os"

	"github.com/sunil-saini/isec/internal/version"
)

const usage = `isec: catch security issues locally, fix them with AI agents, push safer code.

Usage:
  isec scan [flags] [dir]     run every scanner that applies; "isec" alone does the same
                              (default: changes vs origin's default branch; outside a git repo: the whole folder)
  isec doctor                 which tools are installed, docker and SonarQube state
  isec sonar up|down|status|open|purge
  isec plugin install|uninstall [all|claude|codex|antigravity ...]
                              the scan and fix skills for AI agents (install asks which)
  isec hook install|uninstall scan before every git push from this repo
  isec version                the build, for bug reports

Flags:
`

// Main runs one isec command and returns its exit code.
func Main(ctx context.Context, args []string) int {
	return run(ctx, args, streams{out: os.Stdout, err: os.Stderr, in: os.Stdin})
}

// streams are what a command reads from and prints to; tests swap in their own.
type streams struct {
	out, err io.Writer
	in       io.Reader
}

func run(ctx context.Context, args []string, c streams) int {
	if len(args) > 0 {
		switch args[0] {
		case "scan":
			return scan(ctx, args[1:], c)
		case "fix":
			fmt.Fprintln(c.err, "isec: fixing is a skill for AI agents: /isec:fix in Claude Code or Antigravity (set up with isec plugin install)")
			return 2
		case "doctor":
			return doctor(ctx, c.out)
		case "sonar":
			return sonarCmd(ctx, args[1:], c)
		case "plugin":
			return pluginCmd(ctx, args[1:], c)
		case "hook":
			return hookCmd(ctx, args[1:], c)
		case "version", "--version":
			fmt.Fprintln(c.out, version.String())
			return 0
		}
	}
	return scan(ctx, args, c)
}
