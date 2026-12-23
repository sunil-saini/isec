package cli

import (
	"bytes"
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/sunil-saini/isec/internal/execx"
)

func TestDoctor(t *testing.T) {
	sonarAPI(t, http.StatusServiceUnavailable)
	f := fakeExec(t)
	var out bytes.Buffer
	if code := run(context.Background(), []string{"doctor"}, streams{out: &out, err: &out}); code != 0 {
		t.Errorf("doctor: %d\n%s", code, out.String())
	}
	if !strings.Contains(out.String(), "docker daemon: running") || !strings.Contains(out.String(), "sonarqube:     down") || !strings.Contains(out.String(), "present") {
		t.Errorf("doctor output:\n%s", out.String())
	}

	f.fail["image"] = execx.Result{Code: 1}
	execx.LookPath = func(file string) (string, error) {
		if file == "git" {
			return "", errBoom
		}
		return "/bin/" + file, nil
	}
	out.Reset()
	if code := run(context.Background(), []string{"doctor"}, streams{out: &out, err: &out}); code != 1 || !strings.Contains(out.String(), "pulled on first scan") || !strings.Contains(out.String(), "xcode-select --install") {
		t.Errorf("doctor without git: %d\n%s", code, out.String())
	}

	execx.LookPath = func(string) (string, error) { return "", errBoom }
	out.Reset()
	if run(context.Background(), []string{"doctor"}, streams{out: &out, err: &out}); !strings.Contains(out.String(), "docker daemon: not running") {
		t.Errorf("doctor without docker:\n%s", out.String())
	}
}
