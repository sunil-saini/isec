package cli

import (
	"bytes"
	"context"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sunil-saini/isec/internal/execx"
)

func pluginRun(args ...string) (int, string, string) { return pluginAsk("", args...) }

func pluginAsk(stdin string, args ...string) (int, string, string) {
	var out, errb bytes.Buffer
	code := run(context.Background(), append([]string{"plugin"}, args...), streams{out: &out, err: &errb, in: strings.NewReader(stdin)})
	return code, out.String(), errb.String()
}

// fakeAgents records agent commands; list is what "<bin> plugin list" prints, fail a step that exits 1.
func fakeAgents(t *testing.T, list map[string]string, fail string, onPath ...string) *[]string {
	t.Helper()
	calls := &[]string{}
	var mu sync.Mutex
	run, look := execx.Run, execx.LookPath
	execx.Run = func(_ context.Context, _, name string, args ...string) (execx.Result, error) {
		line := name + " " + strings.Join(args, " ")
		if args[1] == "list" {
			return execx.Result{Stdout: []byte(list[name])}, nil
		}
		mu.Lock()
		*calls = append(*calls, line)
		mu.Unlock()
		if line == fail {
			return execx.Result{Code: 1, Stderr: []byte("no network")}, nil
		}
		return execx.Result{}, nil
	}
	execx.LookPath = func(f string) (string, error) {
		if slices.Contains(onPath, f) {
			return "/bin/" + f, nil
		}
		return "", errBoom
	}
	t.Cleanup(func() { execx.Run, execx.LookPath = run, look })
	return calls
}

// byAgent undoes the mixing of agents that run at once; each one's own order stays.
func byAgent(calls []string) []string {
	order := []string{"claude", "codex", "agy"}
	slices.SortStableFunc(calls, func(a, b string) int {
		x, _, _ := strings.Cut(a, " ")
		y, _, _ := strings.Cut(b, " ")
		return slices.Index(order, x) - slices.Index(order, y)
	})
	return calls
}

func TestPluginInstall(t *testing.T) {
	t.Setenv("ISEC_PLUGIN_SOURCE", "")
	calls := fakeAgents(t, nil, "", "claude", "codex", "agy")
	if code, out, errs := pluginRun("install", "all"); code != 0 || strings.Count(out, "✓") != 3 {
		t.Fatalf("install: %d %s%s", code, out, errs)
	}
	want := []string{
		"claude plugin marketplace add sunil-saini/isec",
		"claude plugin marketplace update isec",
		"claude plugin install isec@isec",
		"claude plugin update isec@isec",
		"codex plugin marketplace add sunil-saini/isec",
		"codex plugin marketplace upgrade isec",
		"codex plugin add isec@isec",
		"agy plugin install https://github.com/sunil-saini/isec",
	}
	if !slices.Equal(byAgent(*calls), want) {
		t.Errorf("calls:\n%s", strings.Join(*calls, "\n"))
	}

	t.Setenv("ISEC_PLUGIN_SOURCE", "/clone")
	*calls = nil
	pluginRun("install", "codex", "antigravity")
	if want := []string{"codex plugin marketplace add /clone", "codex plugin add isec@isec", "agy plugin install /clone"}; !slices.Equal(byAgent(*calls), want) {
		t.Errorf("local calls:\n%s", strings.Join(*calls, "\n"))
	}
}

func TestPluginInstallKeepsGoing(t *testing.T) {
	t.Setenv("ISEC_PLUGIN_SOURCE", "")
	fakeAgents(t, nil, "claude plugin marketplace add sunil-saini/isec", "claude", "agy")
	code, out, errs := pluginRun("install", "all")
	if code != 1 || !strings.Contains(errs, "no network") || !strings.Contains(out, "✓ antigravity") {
		t.Errorf("one failing: %d %s%s", code, out, errs)
	}
}

func TestPluginAgentHangs(t *testing.T) {
	fakeAgents(t, nil, "", "codex", "agy")
	limit := agentTimeout
	agentTimeout = 10 * time.Millisecond
	t.Cleanup(func() { agentTimeout = limit })
	execx.Run = func(ctx context.Context, _, name string, args ...string) (execx.Result, error) {
		if name == "codex" {
			<-ctx.Done()
			return execx.Result{Code: -1}, nil
		}
		return execx.Result{}, nil
	}
	code, out, errs := pluginRun("install", "all")
	if code != 1 || !strings.Contains(errs, "no answer in 10ms") || !strings.Contains(out, "✓ antigravity") {
		t.Errorf("%d %s%s", code, out, errs)
	}
}

func TestPluginListsOnlyIsecInCodex(t *testing.T) {
	fakeAgents(t, nil, "", "codex")
	var got string
	execx.Run = func(_ context.Context, _, name string, args ...string) (execx.Result, error) {
		got = name + " " + strings.Join(args, " ")
		return execx.Result{}, nil
	}
	pluginRun("uninstall", "codex")
	if got != "codex plugin list --marketplace isec" {
		t.Error(got)
	}
}

func TestPluginUninstall(t *testing.T) {
	calls := fakeAgents(t, map[string]string{
		"claude": "  ❯ isec@isec\n    Version: 0.1.0\n",
		"codex":  "PLUGIN     STATUS         VERSION\nisec@isec  not installed  0.1.0\n",
		"agy":    "Installed plugins:\n- isec (enabled, 0.1.0)\n",
	}, "", "claude", "codex", "agy")
	code, out, errs := pluginRun("uninstall")
	if code != 0 || !strings.Contains(out, "plugin not installed") {
		t.Fatalf("uninstall: %d %s%s", code, out, errs)
	}
	want := []string{"claude plugin uninstall isec@isec", "claude plugin marketplace remove isec", "agy plugin uninstall isec"}
	if !slices.Equal(byAgent(*calls), want) {
		t.Errorf("calls:\n%s", strings.Join(*calls, "\n"))
	}
}

func TestPluginArgs(t *testing.T) {
	fakeAgents(t, nil, "")
	if code, out, _ := pluginRun("install"); code != 0 || !strings.Contains(out, "no coding agent found") {
		t.Errorf("no agents: %d %s", code, out)
	}
	for _, args := range [][]string{{}, {"list"}, {"install", "vim"}, {"install", "codex"}} {
		if code, _, errs := pluginRun(args...); code != 2 || errs == "" {
			t.Errorf("%v: %d %s", args, code, errs)
		}
	}
}

func TestPluginChoice(t *testing.T) {
	t.Setenv("ISEC_PLUGIN_SOURCE", "")
	codexOnly := map[string]string{"codex": "isec@isec  installed, enabled  0.1.0\n"}
	for _, tc := range []struct {
		name, stdin string
		list        map[string]string
		want        []string
	}{
		{"numbers", "1, 3\n", nil, []string{"claude", "agy"}},
		{"names", "codex\n", nil, []string{"codex"}},
		{"enter, first time", "\n", nil, []string{"claude", "codex", "agy"}},
		{"enter, upgrade", "\n", codexOnly, []string{"codex"}},
		{"all", "all\n", codexOnly, []string{"claude", "codex", "agy"}},
		{"none", "none\n", codexOnly, nil},
		{"asks again", "9\nvim\n2\n", nil, []string{"codex"}},
		{"no input, first time", "", nil, nil},
		{"no input, upgrade", "", codexOnly, []string{"codex"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := fakeAgents(t, tc.list, "", "claude", "codex", "agy")
			code, out, errs := pluginAsk(tc.stdin, "install")
			var got []string
			for _, c := range byAgent(*calls) {
				if bin, _, _ := strings.Cut(c, " "); !slices.Contains(got, bin) {
					got = append(got, bin)
				}
			}
			if code != 0 || !slices.Equal(got, tc.want) {
				t.Errorf("got %v, want %v (%d)\n%s%s", got, tc.want, code, out, errs)
			}
		})
	}
}
