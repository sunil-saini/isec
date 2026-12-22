package cli

import (
	"bytes"
	"context"
	"io"
	"os"
	"strings"
	"testing"

	"github.com/sunil-saini/isec/internal/execx"
	"github.com/sunil-saini/isec/internal/paths"
	"github.com/sunil-saini/isec/internal/version"
)

func TestOfferUpdate(t *testing.T) {
	orig := execx.Attached
	t.Cleanup(func() { execx.Attached = orig })
	pipe, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer pipe.Close()
	defer w.Close()
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()

	release := &version.Release{Tag: "v9.9.9", Command: "shown", Script: "script"}
	for name, c := range map[string]struct {
		ctx       context.Context
		release   *version.Release
		in        io.Reader
		fail      error
		asked     bool // for this release, on an earlier scan
		asks, ran bool
		want      string
	}{
		"none":         {release: nil, in: strings.NewReader("y\n")},
		"yes":          {release: release, in: strings.NewReader("y\n"), asks: true, ran: true, want: "v9.9.9 is available"},
		"no":           {release: release, in: strings.NewReader("\n"), asks: true, want: "shown"},
		"asked before": {release: release, asked: true, in: strings.NewReader("y\n"), want: "shown"},
		"not terminal": {release: release, in: pipe, want: "shown"},
		"hook":         {release: release, want: "shown"},
		"interrupted":  {ctx: cancelled, release: release, in: strings.NewReader("y\n")},
		"fails":        {release: release, in: strings.NewReader("yes\n"), fail: errBoom, asks: true, ran: true, want: "by hand: shown"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv("XDG_CACHE_HOME", t.TempDir())
			if err := os.MkdirAll(paths.Cache(), 0o755); err != nil {
				t.Fatal(err)
			}
			if c.asked {
				release.FirstAsk()
			}
			ran := false
			execx.Attached = func(_ context.Context, script string, _ io.Reader, _, _ io.Writer) error {
				ran = script == "script"
				return c.fail
			}
			ctx := c.ctx
			if ctx == nil {
				ctx = context.Background()
			}
			var out bytes.Buffer
			offerUpdate(ctx, c.release, streams{out: &out, err: &out, in: c.in})
			if ran != c.ran || strings.Contains(out.String(), "[y/N]") != c.asks || !strings.Contains(out.String(), c.want) || (c.want == "") != (out.Len() == 0) {
				t.Errorf("ran %v\n%s", ran, out.String())
			}
		})
	}
}

func TestYesStopsOnInterrupt(t *testing.T) {
	r, w := io.Pipe()
	defer w.Close()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if yes(ctx, streams{in: r}) {
		t.Error("interrupted counts as yes")
	}
}
