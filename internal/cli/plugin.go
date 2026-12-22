package cli

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sunil-saini/isec/internal/execx"
	"github.com/sunil-saini/isec/internal/findings"
)

const (
	pluginRepo  = "sunil-saini/isec"
	pluginID    = "isec@isec" // plugin@marketplace
	pluginUsage = "usage: isec plugin install|uninstall [all|claude|codex|antigravity ...]"
)

// agentTimeout is a variable so tests needn't wait for it.
var agentTimeout = 2 * time.Minute

type agent struct {
	name, bin, reload string
	list              []string // flags that keep "plugin list" to isec's marketplace
	install           func(src string, local bool) [][]string
	uninstall         [][]string
	installed         *regexp.Regexp // matched against the output of "plugin list"
}

// Every agent reads the manifests in .claude-plugin. Each install also upgrades.
var agents = []agent{
	{
		name: "claude", bin: "claude", reload: "run /reload-plugins in open sessions",
		install: func(src string, _ bool) [][]string {
			return [][]string{
				{"marketplace", "add", src},
				{"marketplace", "update", "isec"},
				{"install", pluginID},
				{"update", pluginID},
			}
		},
		uninstall: [][]string{{"uninstall", pluginID}, {"marketplace", "remove", "isec"}},
		installed: regexp.MustCompile(pluginID),
	},
	{
		name: "codex", bin: "codex", reload: "start a new session",
		// The full list also loads OpenAI's online catalogue, which can hang.
		list: []string{"--marketplace", "isec"},
		install: func(src string, local bool) [][]string {
			steps := [][]string{{"marketplace", "add", src}}
			if !local { // codex refuses to upgrade a marketplace that isn't from Git
				steps = append(steps, []string{"marketplace", "upgrade", "isec"})
			}
			return append(steps, []string{"add", pluginID})
		},
		uninstall: [][]string{{"remove", pluginID}, {"marketplace", "remove", "isec"}},
		installed: regexp.MustCompile(pluginID + `\s+installed`),
	},
	{
		name: "antigravity", bin: "agy", reload: "start a new session",
		install: func(src string, local bool) [][]string {
			if !local {
				src = "https://github.com/" + src
			}
			return [][]string{{"install", src}}
		},
		uninstall: [][]string{{"uninstall", "isec"}},
		installed: regexp.MustCompile(`(?m)^- isec \(`),
	},
}

func pluginCmd(ctx context.Context, args []string, c streams) int {
	if len(args) == 0 || (args[0] != "install" && args[0] != "uninstall") {
		fmt.Fprintln(c.err, pluginUsage)
		return 2
	}
	picked, err := namedAgents(args[1:])
	if err != nil {
		fmt.Fprintln(c.err, "isec:", err)
		return 2
	}
	if len(picked) == 0 {
		fmt.Fprintln(c.out, "no coding agent found (claude, codex, agy); nothing to do")
		return 0
	}
	if args[0] == "install" && len(args) == 1 {
		if picked = chooseAgents(ctx, picked, c); len(picked) == 0 {
			fmt.Fprintln(c.out, "no agent chosen; later: isec plugin install [all|claude|codex|antigravity ...]")
			return 0
		}
	}
	if args[0] == "uninstall" {
		return forEachAgent(ctx, picked, uninstallPlugin, c)
	}
	return forEachAgent(ctx, picked, installPlugin, c)
}

// forEachAgent works on all of them at once, as each takes several seconds.
func forEachAgent(ctx context.Context, picked []agent, act func(context.Context, agent) (string, error), c streams) int {
	p := newProgress(c.out, findings.StyleFor(c.out))
	p.nameW = 12
	var failed atomic.Bool
	var wg sync.WaitGroup
	for _, a := range picked {
		p.start(a.name)
		wg.Go(func() {
			msg, err := act(ctx, a)
			if err != nil {
				failed.Store(true)
				p.finish(a.name, c.err, fmt.Sprintf("  ✗ %-*s %v", p.nameW, a.name, err))
				return
			}
			p.finish(a.name, c.out, fmt.Sprintf("  ✓ %-*s %s", p.nameW, a.name, msg))
		})
	}
	wg.Wait()
	p.close()
	if failed.Load() {
		return 1
	}
	return 0
}

// namedAgents returns the named agents, or every one on PATH for none or "all".
func namedAgents(names []string) ([]agent, error) {
	var picked []agent
	if len(names) == 0 || (len(names) == 1 && names[0] == "all") {
		for _, a := range agents {
			if execx.Have(a.bin) {
				picked = append(picked, a)
			}
		}
		return picked, nil
	}
	for _, n := range names {
		a, ok := findAgent(n)
		if !ok {
			return nil, fmt.Errorf("unknown agent %q; %s", n, pluginUsage)
		}
		if !execx.Have(a.bin) {
			return nil, fmt.Errorf("%s: %s is not on PATH", a.name, a.bin)
		}
		picked = append(picked, a)
	}
	return picked, nil
}

// chooseAgents asks which agents to set up. Without a terminal it only upgrades
// the ones that already have the plugin, so nothing new is added unasked.
func chooseAgents(ctx context.Context, found []agent, c streams) []agent {
	var have []agent
	fmt.Fprintln(c.out, "Add the isec scan and fix skills to:")
	for i, a := range found {
		mark := ""
		if ok, err := hasPlugin(ctx, a); err == nil && ok {
			have = append(have, a)
			mark = " (installed)"
		}
		fmt.Fprintf(c.out, "  %d) %s%s\n", i+1, a.name, mark)
	}
	if !interactive(c.in) {
		return have
	}
	def, hint := found, "all"
	if len(have) > 0 {
		def, hint = have, "upgrade installed"
	}
	in := bufio.NewScanner(c.in)
	for {
		fmt.Fprintf(c.out, "Numbers or names, all, or none [%s]: ", hint)
		if !in.Scan() {
			fmt.Fprintln(c.out)
			return have
		}
		picked, err := parseChoice(in.Text(), found, def)
		if err == nil {
			return picked
		}
		fmt.Fprintln(c.out, err)
	}
}

// interactive takes a reader or writer; anything but a file is a test's stand-in.
func interactive(stream any) bool {
	f, ok := stream.(*os.File)
	if !ok {
		return stream != nil
	}
	st, err := f.Stat()
	return err == nil && st.Mode()&os.ModeCharDevice != 0
}

func parseChoice(line string, found, def []agent) ([]agent, error) {
	words := strings.Fields(strings.ReplaceAll(strings.ToLower(line), ",", " "))
	if len(words) == 0 {
		return def, nil
	}
	if len(words) == 1 && words[0] == "all" {
		return found, nil
	}
	if len(words) == 1 && words[0] == "none" {
		return nil, nil
	}
	want := map[string]bool{}
	for _, w := range words {
		if n, err := strconv.Atoi(w); err == nil && n >= 1 && n <= len(found) {
			want[found[n-1].name] = true
			continue
		}
		a, ok := findAgent(w)
		if !ok || !execx.Have(a.bin) {
			return nil, fmt.Errorf("%q is not in the list", w)
		}
		want[a.name] = true
	}
	var picked []agent
	for _, a := range found {
		if want[a.name] {
			picked = append(picked, a)
		}
	}
	return picked, nil
}

func findAgent(name string) (agent, bool) {
	for _, a := range agents {
		if name == a.name || name == a.bin {
			return a, true
		}
	}
	return agent{}, false
}

func installPlugin(ctx context.Context, a agent) (string, error) {
	src, local := pluginRepo, false
	if dir := os.Getenv("ISEC_PLUGIN_SOURCE"); dir != "" {
		src, local = dir, true
	}
	if err := runPlugin(ctx, a, a.install(src, local)); err != nil {
		return "", err
	}
	return "plugin installed; " + a.reload, nil
}

func uninstallPlugin(ctx context.Context, a agent) (string, error) {
	ok, err := hasPlugin(ctx, a)
	if err != nil {
		return "", err
	}
	if !ok {
		return "plugin not installed", nil
	}
	if err := runPlugin(ctx, a, a.uninstall); err != nil {
		return "", err
	}
	return "plugin removed; " + a.reload, nil
}

func hasPlugin(ctx context.Context, a agent) (bool, error) {
	res, err := agentRun(ctx, a, append([]string{"list"}, a.list...))
	if err != nil {
		return false, err
	}
	if res.Code != 0 {
		return false, fmt.Errorf("%s plugin list: %s", a.bin, output(res))
	}
	return a.installed.Match(res.Stdout), nil
}

// agentRun gives up on an agent that hangs, so the others still get their turn.
func agentRun(ctx context.Context, a agent, args []string) (execx.Result, error) {
	limited, cancel := context.WithTimeout(ctx, agentTimeout)
	defer cancel()
	res, err := execx.Run(limited, "", a.bin, append([]string{"plugin"}, args...)...)
	if ctx.Err() == nil && limited.Err() != nil {
		return res, fmt.Errorf("%s plugin %s: no answer in %s", a.bin, strings.Join(args, " "), agentTimeout)
	}
	return res, err
}

func runPlugin(ctx context.Context, a agent, steps [][]string) error {
	for _, s := range steps {
		res, err := agentRun(ctx, a, s)
		if err != nil {
			return err
		}
		if res.Code != 0 {
			return fmt.Errorf("%s plugin %s: %s", a.bin, strings.Join(s, " "), output(res))
		}
	}
	return nil
}

func output(r execx.Result) string {
	return execx.Tail(append(append([]byte{}, r.Stdout...), r.Stderr...), 3)
}
