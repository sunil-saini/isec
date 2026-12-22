package cli

import (
	"bytes"
	"context"
	"strings"
	"testing"
)

func TestRunVersionAndDefaults(t *testing.T) {
	var out bytes.Buffer
	if run(context.Background(), []string{"version"}, streams{out: &out, err: &out}) != 0 || !strings.HasPrefix(out.String(), "isec dev") {
		t.Errorf("version: %q", out.String())
	}
	out.Reset()
	if run(context.Background(), []string{"fix"}, streams{out: &out, err: &out}) != 2 || !strings.Contains(out.String(), "/isec:fix") {
		t.Errorf("fix: %q", out.String())
	}
	if len(scannerNames()) != 6 {
		t.Errorf("names = %v", scannerNames())
	}
	o, dir, err := parse(nil, &out)
	if err != nil || dir != "." || o.dockerfile != "" {
		t.Errorf("defaults: %+v %s %v", o, dir, err)
	}
}
