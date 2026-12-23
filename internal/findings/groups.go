package findings

import (
	"fmt"
	"io"
	"path"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// How much of a long list is shown; --all shows everything.
const (
	maxVulns     = 3
	maxLocations = 5
)

// group is what one fix deals with: the vulns of one package, or one rule in every place.
type group struct {
	head Finding // the most severe one, since findings come sorted
	all  []Finding
}

func groupFindings(fs []Finding) []group {
	idx := map[string]int{}
	var out []group
	for _, f := range fs {
		k := groupKey(f)
		if i, ok := idx[k]; ok {
			out[i].all = append(out[i].all, f)
			continue
		}
		idx[k] = len(out)
		out = append(out, group{head: f, all: []Finding{f}})
	}
	return out
}

func groupKey(f Finding) string {
	switch f.Category {
	case Vuln:
		return strings.Join([]string{"package", f.Package}, "\x00")
	case Code, Hotspot, Misconfig:
		return strings.Join([]string{f.Tool, f.Rule, string(f.Severity)}, "\x00")
	}
	return strings.Join([]string{f.Tool, f.Rule, string(f.Severity), f.Message}, "\x00")
}

// writeFindings reports whether it left any out.
func writeFindings(w io.Writer, st Style, title string, fs []Finding, all bool) (cut bool) {
	if len(fs) == 0 {
		return false
	}
	section(w, title, fmt.Sprintf("· %d", len(fs)))
	for i, g := range groupFindings(fs) {
		if i > 0 {
			fmt.Fprintln(w)
		}
		name, lines, short := g.head.Rule, []string(nil), false
		if g.head.Category == Vuln {
			name = g.head.Package
			lines, short = packageLines(st, g.all, all)
		} else {
			lines, short = ruleLines(st, g, all)
		}
		cut = cut || short
		fmt.Fprintf(w, "  %s %s %s\n", st.sevBadge(g.head.Severity), st.Bold(name), st.Dim("· "+g.note()))
		for _, l := range lines {
			fmt.Fprintln(w, "  "+st.sevText(g.head.Severity, "│")+" "+l)
		}
	}
	return cut
}

func (g group) note() string {
	tool := g.head.Tool
	for _, f := range g.all[1:] {
		tool = join(tool, f.Tool, "+")
	}
	if g.head.Category != Vuln {
		return tool
	}
	if n := len(firstOfEach(g.all, func(f Finding) string { return f.Rule })); n > 1 {
		return fmt.Sprintf("%d vulnerabilities · %s", n, tool)
	}
	return "1 vulnerability · " + tool
}

func firstOfEach(fs []Finding, key func(Finding) string) []Finding {
	seen := map[string]bool{}
	return slices.DeleteFunc(slices.Clone(fs), func(f Finding) bool {
		k := key(f)
		dup := seen[k]
		seen[k] = true
		return dup
	})
}

// packageLines: a line per installed version with the upgrade to make, then the vulns.
func packageLines(st Style, fs []Finding, all bool) (lines []string, cut bool) {
	versions := firstOfEach(fs, func(f Finding) string { return f.Version })
	verW := 0
	for _, v := range versions {
		verW = max(verW, utf8.RuneCountInString(v.Version))
	}
	for _, v := range versions {
		same := slices.DeleteFunc(slices.Clone(fs), func(f Finding) bool { return f.Version != v.Version })
		where := ""
		for _, f := range same {
			where = joinTargets(where, f.Target)
		}
		line := st.Cyan(pad(v.Version, verW)) + "  " + fixNote(st, same)
		if where != "" {
			line += st.Dim("  in " + where)
		}
		lines = append(lines, line)
	}
	vulns := firstOfEach(fs, func(f Finding) string { return f.Rule })
	shown := limit(len(vulns), maxVulns, all)
	ruleW := 0
	for _, f := range vulns[:shown] {
		ruleW = max(ruleW, utf8.RuneCountInString(f.Rule))
	}
	for _, f := range vulns[:shown] {
		line := "  " + st.sevText(f.Severity, pad(string(f.Severity), 8)) + "  " + pad(f.Rule, ruleW) + "  "
		lines = append(lines, strings.TrimRight(line+truncate(shortMessage(f), textWidth()-4-visible(line)), " "))
	}
	return more(st, lines, len(vulns)-shown)
}

func fixNote(st Style, fs []Finding) string {
	unfixed := 0
	for _, f := range fs {
		if f.Fixed == "" {
			unfixed++
		}
	}
	if slices.ContainsFunc(fs, func(f Finding) bool { return f.Malicious && f.Fixed == "" }) {
		return st.Red("malicious package: remove it")
	}
	if unfixed == len(fs) {
		return st.Dim("no fix yet")
	}
	note := ""
	if v := upgrade(fs); v != "" {
		note = st.Green("→ " + v)
	} else {
		note = st.Green("→ see each fix with --json")
	}
	if unfixed > 0 {
		note += st.Dim(fmt.Sprintf(" (%d without a fix yet)", unfixed))
	}
	return note
}

// ruleLines: the message once when every place has the same one, else next to each place.
func ruleLines(st Style, g group, all bool) (lines []string, cut bool) {
	same := !slices.ContainsFunc(g.all, func(f Finding) bool { return f.Message != g.head.Message })
	if same && strings.TrimSpace(g.head.Message) != "" {
		lines = wrap(g.head.Message, textWidth()-6)
	}
	shown := len(g.all)
	if g.head.Category != Secret {
		shown = limit(shown, maxLocations, all)
	}
	for _, f := range g.all[:shown] {
		lines = append(lines, "  "+st.Cyan(f.Location()))
		if !same {
			lines = append(lines, "    "+truncate(f.Message, textWidth()-8))
		}
	}
	return more(st, lines, len(g.all)-shown)
}

// limit never leaves out a single one: the line saying so would take the same room.
func limit(n, most int, all bool) int {
	if all || n <= most+1 {
		return n
	}
	return most
}

func more(st Style, lines []string, n int) ([]string, bool) {
	if n == 0 {
		return lines, false
	}
	return append(lines, "  "+st.Dim(fmt.Sprintf("… and %d more", n))), true
}

func truncate(s string, n int) string {
	n = max(n, 20)
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	return strings.TrimSpace(string([]rune(s)[:n-1])) + "…"
}

var (
	tagged     = regexp.MustCompile(`^(?:\[[^\]]*\] )*`)
	aboutIt    = regexp.MustCompile(`^[^.]{1,120}? is an? [^.]+\. `)
	whichOnes  = regexp.MustCompile(`^(?:Prior to|Before|From|In|Starting|Versions?) [^,]*\d[^,]*, `)
	namePrefix = regexp.MustCompile(`^\S+: `)
)

// shortMessage skips to what goes wrong: advisories start with what the package is and which
// versions are affected, which the report already says.
func shortMessage(f Finding) string {
	tag := tagged.FindString(f.Message)
	msg := f.Message[len(tag):]
	msg = msg[len(aboutIt.FindString(msg)):]
	msg = msg[len(whichOnes.FindString(msg)):]
	name := strings.ToLower(path.Base(strings.ReplaceAll(f.Package, ":", "/")))
	for p := namePrefix.FindString(msg); p != "" && strings.Contains(strings.ToLower(p), name); p = namePrefix.FindString(msg) {
		msg = msg[len(p):]
	}
	if c, n := utf8.DecodeRuneInString(msg); n > 0 {
		msg = string(unicode.ToUpper(c)) + msg[n:]
	}
	return tag + msg
}
