package cli

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sunil-saini/isec/internal/execx"
	"github.com/sunil-saini/isec/internal/sonar"
)

// sonarAPI: a status endpoint and a token, enough for the sonar subcommands.
func sonarAPI(t *testing.T, status int) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if status != http.StatusOK {
			http.Error(w, "", status)
			return
		}
		_, _ = w.Write([]byte(`{"status":"UP"}`))
	}))
	t.Cleanup(srv.Close)
	u, _ := url.Parse(srv.URL)
	port := sonar.Port
	sonar.Port = u.Port()
	t.Cleanup(func() { sonar.Port = port })
	cfg := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", cfg)
	if err := os.MkdirAll(filepath.Join(cfg, "isec", "sonar"), 0o700); err != nil {
		t.Fatal(err)
	}
	put(t, filepath.Join(cfg, "isec", "sonar"), "token", "squ_1\n")
}

func sonarRun(t *testing.T, stdin string, args ...string) (int, string, string) {
	t.Helper()
	var out, errb bytes.Buffer
	code := run(context.Background(), append([]string{"sonar"}, args...), streams{out: &out, err: &errb, in: strings.NewReader(stdin)})
	return code, out.String(), errb.String()
}

func TestSonarCmd(t *testing.T) {
	sonarAPI(t, http.StatusOK)
	f := fakeExec(t)
	for _, c := range []struct {
		args  []string
		stdin string
		code  int
		out   string
	}{
		{nil, "", 2, ""},
		{[]string{"sideways"}, "", 2, ""},
		{[]string{"status"}, "", 0, "up"},
		{[]string{"up"}, "", 0, "SonarQube up at"},
		{[]string{"down"}, "", 0, ""},
		{[]string{"open"}, "", 0, ""},
		{[]string{"purge"}, "n\n", 1, "[y/N]"},
		{[]string{"purge"}, "y\n", 0, "[y/N]"},
	} {
		code, out, _ := sonarRun(t, c.stdin, c.args...)
		if code != c.code || !strings.Contains(out, c.out) {
			t.Errorf("%v: code %d out %q", c.args, code, out)
		}
	}
	if !f.ran("compose") {
		t.Errorf("calls = %v", f.calls)
	}
	f.fail["compose"] = execx.Result{Code: 1, Stderr: []byte("no daemon")}
	if code, _, log := sonarRun(t, "", "down"); code != 1 || !strings.Contains(log, "no daemon") {
		t.Errorf("down failing: %d %s", code, log)
	}
}
