package cli

import (
	"context"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"time"

	"github.com/sunil-saini/isec/internal/execx"
	"github.com/sunil-saini/isec/internal/paths"
	"github.com/sunil-saini/isec/internal/runners"
	"github.com/sunil-saini/isec/internal/sonar"
	"github.com/sunil-saini/isec/internal/version"
)

var hostTools = []struct{ bin, install, use string }{
	{"git", "xcode-select --install", "required"},
	{"docker", "Docker Desktop", "required: every scanner runs in a container"},
	{"go", "brew install go", "Go repos only: coverage and govulncheck"},
}

func doctor(ctx context.Context, w io.Writer) int {
	fmt.Fprintf(w, "  %s\n\n", version.String())
	if u := version.Update(ctx); u != nil {
		fmt.Fprintf(w, "  %s\n\n", u)
	}
	missing := 0
	for _, t := range hostTools {
		if p, err := execx.LookPath(t.bin); err == nil {
			fmt.Fprintf(w, "  ✓ %-12s %s\n", t.bin, p)
		} else {
			missing++
			fmt.Fprintf(w, "  ✗ %-12s %-28s install: %s\n", t.bin, "("+t.use+")", t.install)
		}
	}
	up := dockerUp(ctx)
	d := "not running"
	if up {
		d = "running"
	}
	fmt.Fprintf(w, "\n  docker daemon: %s\n  sonarqube:     %s (%s)\n", d, sonar.Status(ctx), sonar.URL())
	if up {
		doctorImages(ctx, w)
	}
	fmt.Fprintf(w, "  state:         %s\n  reports:       %s\n", paths.Config(), filepath.Join(paths.Cache(), "reports"))
	if missing > 0 {
		return 1
	}
	return 0
}

func doctorImages(ctx context.Context, w io.Writer) {
	fmt.Fprintln(w, "  images:")
	for _, img := range runners.Images() {
		state := "pulled on first scan"
		if res, err := execx.Run(ctx, "", "docker", "image", "inspect", img); err == nil && res.Code == 0 {
			state = "present"
		}
		name, _, _ := strings.Cut(img, "@")
		fmt.Fprintf(w, "    %-48s %s\n", name, state)
	}
}

func dockerUp(ctx context.Context) bool {
	if !execx.Have("docker") {
		return false
	}
	c, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	res, err := execx.Run(c, "", "docker", "info", "--format", "{{.ServerVersion}}")
	return err == nil && res.Code == 0
}
