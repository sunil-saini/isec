package cli

import (
	"flag"
	"fmt"
	"io"
	"strings"

	"github.com/sunil-saini/isec/internal/runners"
)

type opts struct {
	full, jsonOut, all, noTests, noImage bool
	unchanged                            bool // full because the branch has no changes
	base, only, skip, image, dockerfile  string
}

func parse(args []string, stderr io.Writer) (opts, string, error) {
	var o opts
	fl := flag.NewFlagSet("isec", flag.ContinueOnError)
	fl.SetOutput(stderr)
	fl.Usage = func() { fmt.Fprint(stderr, usage); fl.PrintDefaults() }
	fl.BoolVar(&o.full, "full", false, "report everything, not only what this branch changed (already so when it changed nothing)")
	fl.StringVar(&o.base, "base", "", "compare with this ref, even when nothing changed (default: origin's default branch)")
	fl.StringVar(&o.only, "only", "", "comma-separated scanners to run: "+strings.Join(scannerNames(), ","))
	fl.StringVar(&o.skip, "skip", "", "comma-separated scanners to skip")
	fl.StringVar(&o.image, "image", "", "scan this image instead of building one")
	fl.StringVar(&o.dockerfile, "dockerfile", "", "build only this Dockerfile (default: each one in the repo)")
	fl.BoolVar(&o.noImage, "no-image", false, "skip the image build and image scanners")
	fl.BoolVar(&o.noTests, "no-tests", false, "skip go test, which runs the repo's code (SonarQube then has no coverage)")
	fl.BoolVar(&o.jsonOut, "json", false, "print the report as JSON")
	fl.BoolVar(&o.all, "all", false, "list non-blocking findings too")
	if err := fl.Parse(args); err != nil {
		return o, "", err
	}
	dir := "."
	if fl.NArg() > 0 {
		dir = fl.Arg(0)
	}
	return o, dir, nil
}

// registry is a variable so tests can run the pipeline with stand-in scanners.
var registry = runners.All

func scannerNames() []string {
	var n []string
	for _, r := range registry() {
		n = append(n, r.Name)
	}
	return n
}

func commaSet(s string) map[string]bool {
	m := map[string]bool{}
	for _, x := range strings.Split(s, ",") {
		if x = strings.TrimSpace(x); x != "" {
			m[x] = true
		}
	}
	return m
}
