package findings

import (
	"fmt"
	"io"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// BuildStep is the image build's row in the tool summary; it reports no findings.
const BuildStep = "docker-build"

// Style paints text with ANSI colours when the writer is a terminal and NO_COLOR is unset.
type Style struct{ on bool }

func StyleFor(w io.Writer) Style {
	f, ok := w.(*os.File)
	if !ok || os.Getenv("NO_COLOR") != "" || os.Getenv("TERM") == "dumb" {
		return Style{}
	}
	fi, err := f.Stat()
	return Style{on: err == nil && fi.Mode()&os.ModeCharDevice != 0}
}

// Live: the writer is a terminal, so redrawing a line in place works.
func (s Style) Live() bool { return s.on }

func (s Style) paint(code, t string) string {
	if !s.on || t == "" {
		return t
	}
	return "\x1b[" + code + "m" + t + "\x1b[0m"
}

func (s Style) Bold(t string) string   { return s.paint("1", t) }
func (s Style) Dim(t string) string    { return s.paint("2", t) }
func (s Style) Red(t string) string    { return s.paint("31", t) }
func (s Style) Green(t string) string  { return s.paint("32", t) }
func (s Style) Yellow(t string) string { return s.paint("33", t) }
func (s Style) Cyan(t string) string   { return s.paint("36", t) }

var sevColour = map[Severity][2]string{
	Critical: {"35", "1;97;45"},
	High:     {"31", "1;97;41"},
	Medium:   {"33", "1;30;43"},
	Low:      {"34", "1;97;44"},
	Info:     {"2", "1;30;47"},
}

// badge is a fixed-width label on a coloured background, so rows line up either way.
func (s Style) badge(code, t string, w int) string {
	return s.paint(code, " "+t+" ") + strings.Repeat(" ", max(0, w-utf8.RuneCountInString(t)))
}

func (s Style) sevBadge(v Severity) string          { return s.badge(sevColour[v][1], string(v), 8) }
func (s Style) sevText(v Severity, t string) string { return s.paint(sevColour[v][0], t) }

// rule is a section heading, "── Title · note ───", drawn width columns wide (indent included).
func (s Style) rule(title, note string, width int) string {
	tail := " "
	if note != "" {
		tail = " " + note + " "
	}
	used := 2 + 3 + utf8.RuneCountInString(title) + utf8.RuneCountInString(tail)
	return "  " + s.Dim("── ") + s.Bold(title) + s.Dim(tail+strings.Repeat("─", max(3, width-used)))
}

const ruleMark = "\x00rule\x00"

// section marks where a rule goes; render draws it once the body's width is known.
func section(w io.Writer, title, note string) {
	fmt.Fprintf(w, "\n%s%s\x00%s\n\n", ruleMark, title, note)
}

// render writes body with its rules drawn as wide as its widest line, so they end with the
// content rather than at the terminal's edge. It returns that width.
func render(w io.Writer, st Style, body string, atLeast int) int {
	lines := strings.Split(body, "\n")
	width := atLeast
	for _, l := range lines {
		if !strings.HasPrefix(l, ruleMark) {
			width = max(width, visible(l))
		}
	}
	width = max(min(width, Width()), 40)
	for i, l := range lines {
		if rest, ok := strings.CutPrefix(l, ruleMark); ok {
			title, note, _ := strings.Cut(rest, "\x00")
			lines[i] = st.rule(title, note, width)
		}
	}
	fmt.Fprint(w, strings.Join(lines, "\n"))
	return width
}

// Width is the terminal's width: $COLUMNS, else the tty's own size, else 100.
func Width() int {
	n, err := strconv.Atoi(os.Getenv("COLUMNS"))
	if err != nil {
		n = ttyWidth()
	}
	if n <= 0 {
		return 100
	}
	return min(max(n, 60), 200)
}

// textWidth caps prose: long lines on a wide terminal are hard to read.
func textWidth() int { return min(Width(), 100) }

// Plural: Plural(1, "finding") is "1 finding", Plural(3, "finding") "3 findings".
func Plural(n int, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	return fmt.Sprintf("%d %ss", n, noun)
}

// Clean makes text from a scanned repo safe to print: control codes in it could move the
// cursor and fake a result.
func Clean(s string) string {
	return strings.Map(func(c rune) rune {
		switch {
		case unicode.IsSpace(c):
			return ' '
		case unicode.IsControl(c), unicode.Is(unicode.Cf, c): // Cf: invisible, such as right-to-left marks
			return utf8.RuneError
		}
		return c
	}, s)
}

// printable is a copy with everything the scanners reported cleaned.
func (r *Report) printable() *Report {
	c := *r
	c.Tools, c.Findings, c.Extra = slices.Clone(r.Tools), slices.Clone(r.Findings), slices.Clone(r.Extra)
	for i := range c.Tools {
		c.Tools[i].Detail = Clean(c.Tools[i].Detail)
	}
	for i := range c.Findings {
		f := &c.Findings[i]
		for _, s := range []*string{&f.Rule, &f.Message, &f.File, &f.Package, &f.Version, &f.Fixed, &f.Target} {
			*s = Clean(*s)
		}
	}
	for i := range c.Extra {
		c.Extra[i] = Clean(c.Extra[i])
	}
	return &c
}

// Text prints the tool summary, then blocking findings; all=true adds the non-blocking ones.
func (r *Report) Text(out io.Writer, all bool) {
	st := StyleFor(out)
	p := r.printable()
	var b strings.Builder
	w := &b
	section(w, "Scanners", "")
	p.writeTools(w, st)
	var blocking, rest []Finding
	for _, f := range p.Findings {
		if f.Blocking {
			blocking = append(blocking, f)
		} else if all {
			rest = append(rest, f)
		}
	}
	writeFindings(w, st, "Blocking", blocking)
	writeFindings(w, st, "Not blocking", rest)
	if len(p.Extra) > 0 {
		fmt.Fprintln(w)
		for _, n := range p.Extra {
			for i, l := range wrap(n, Width()-6) {
				lead := "  " + st.Cyan("ℹ") + " "
				if i > 0 {
					lead = "    "
				}
				fmt.Fprintln(w, lead+st.Dim(l))
			}
		}
	}
	r.width = render(out, st, b.String(), 0)
}

// Footer closes the report: severity totals, where the JSON went, and the verdict.
func (r *Report) Footer(out io.Writer, reportPath string, took time.Duration) {
	st := StyleFor(out)
	var b strings.Builder
	w := &b
	section(w, "Summary", "")
	row := func(k, v string) { fmt.Fprintf(w, "  %s  %s\n", st.Dim(fmt.Sprintf("%-8s", k)), v) }
	row("findings", r.tally(st))
	row("report", Clean(reportPath))
	row("took", took.Round(time.Second).String())
	fmt.Fprintf(w, "\n  %s\n\n", r.verdict(st))
	render(out, st, b.String(), r.width)
}

func (r *Report) tally(st Style) string {
	if len(r.Findings) == 0 {
		return st.Green("none")
	}
	n := map[Severity]int{}
	for _, f := range r.Findings {
		n[f.Severity]++
	}
	var parts []string
	for _, v := range []Severity{Critical, High, Medium, Low, Info} {
		if n[v] > 0 {
			parts = append(parts, st.sevText(v, fmt.Sprintf("%d %s", n[v], strings.ToLower(string(v)))))
		}
	}
	return strings.Join(parts, st.Dim(" · ")) + st.Dim(fmt.Sprintf("  (%d blocking)", r.Blocking()))
}

func (r *Report) verdict(st Style) string {
	switch {
	case r.Blocking() > 0:
		return st.badge("1;97;41", "FAIL", 4) + " " + st.Bold(st.Red(Plural(r.Blocking(), "blocking finding")))
	case r.Errors() > 0:
		return st.badge("1;30;43", "WARN", 4) + " " + st.Bold(st.Yellow("no blocking findings, but "+Plural(r.Errors(), "scanner")+" failed"))
	}
	return st.badge("1;30;42", "PASS", 4) + " " + st.Bold(st.Green("clean"))
}

func (r *Report) writeTools(w io.Writer, st Style) {
	nameW := 0
	for _, t := range r.Tools {
		nameW = max(nameW, len(t.Tool))
	}
	indent := strings.Repeat(" ", 4+nameW+2)
	for _, t := range r.Tools {
		mark, summary, detail := toolLine(st, t)
		fmt.Fprintf(w, "  %s %s  %s", mark, pad(t.Tool, nameW), summary)
		text, links := splitLinks(detail)
		if text != "" {
			lines := wrap(text, Width()-len(indent)-visible(summary)-3)
			fmt.Fprint(w, st.Dim(" · "+lines[0]))
			for _, l := range lines[1:] {
				fmt.Fprint(w, "\n"+indent+st.Dim(l))
			}
		}
		fmt.Fprintln(w)
		for _, l := range links {
			fmt.Fprintln(w, indent+st.Cyan(l))
		}
	}
}

// splitLinks pulls URLs out of a " · "-separated detail so each prints whole on its own line,
// where the terminal can open it.
func splitLinks(detail string) (text string, links []string) {
	var parts []string
	for _, p := range strings.Split(detail, " · ") {
		switch {
		case strings.HasPrefix(p, "http://"), strings.HasPrefix(p, "https://"):
			links = append(links, p)
		case p != "":
			parts = append(parts, p)
		}
	}
	return strings.Join(parts, " · "), links
}

func toolLine(st Style, t Status) (mark, summary, detail string) {
	switch {
	case t.State == Errored:
		return st.Red("✗"), st.Red("failed"), t.Detail
	case t.State == Skipped:
		return st.Dim("○"), st.Dim("skipped"), t.Detail
	case t.Tool == BuildStep:
		return st.Green("✓"), "built", t.Detail
	case t.Blocked > 0:
		return st.Red("✗"), st.Red(fmt.Sprintf("%d blocking", t.Blocked)) + st.Dim(fmt.Sprintf(" of %d", t.Count)), t.Detail
	case t.Count > 0:
		return st.Yellow("!"), st.Yellow(Plural(t.Count, "finding")) + st.Dim(", none blocking"), t.Detail
	}
	return st.Green("✓"), st.Green("clean"), t.Detail
}

// group is one rule's report by one tool: the same advisory hitting several packages or
// lines is shown once with each location under it.
type group struct {
	head Finding
	locs []Finding
}

func groupFindings(fs []Finding) []group {
	idx := map[string]int{}
	var out []group
	for _, f := range fs {
		k := strings.Join([]string{f.Tool, f.Rule, string(f.Severity), f.Message}, "\x00")
		if i, ok := idx[k]; ok {
			out[i].locs = append(out[i].locs, f)
			continue
		}
		idx[k] = len(out)
		out = append(out, group{head: f, locs: []Finding{f}})
	}
	return out
}

func writeFindings(w io.Writer, st Style, title string, fs []Finding) {
	if len(fs) == 0 {
		return
	}
	section(w, title, fmt.Sprintf("· %d", len(fs)))
	for i, g := range groupFindings(fs) {
		if i > 0 {
			fmt.Fprintln(w)
		}
		h := g.head
		gutter := "  " + st.sevText(h.Severity, "│") + " "
		fmt.Fprintf(w, "  %s %s %s\n", st.sevBadge(h.Severity), st.Bold(h.Rule), st.Dim("· "+h.Tool))
		if strings.TrimSpace(h.Message) != "" {
			for _, l := range wrap(h.Message, textWidth()-6) {
				fmt.Fprintln(w, gutter+l)
			}
		}
		for _, l := range locations(st, g.locs) {
			fmt.Fprintln(w, gutter+"  "+l)
		}
	}
}

func locations(st Style, fs []Finding) []string {
	pkgW, verW := 0, 0
	for _, f := range fs {
		if f.Package != "" {
			pkgW = max(pkgW, utf8.RuneCountInString(f.Package))
			verW = max(verW, utf8.RuneCountInString(f.Version))
		}
	}
	var out []string
	for _, f := range fs {
		if f.Package == "" {
			out = append(out, st.Cyan(f.Location()))
			continue
		}
		fix := st.Green("→ " + f.Fixed)
		if f.Fixed == "" {
			fix = st.Dim("no fix yet")
		}
		line := st.Cyan(pad(f.Package, pkgW)) + "  " + pad(f.Version, verW) + "  " + fix
		if f.Target != "" {
			line += st.Dim("  in " + f.Target)
		}
		out = append(out, line)
	}
	return out
}

// visible is the width of s on screen, without its colour codes.
func visible(s string) int {
	n, esc := 0, false
	for _, r := range s {
		switch {
		case r == '\x1b':
			esc = true
		case esc:
			esc = r != 'm'
		default:
			n++
		}
	}
	return n
}

func pad(s string, n int) string {
	return s + strings.Repeat(" ", max(0, n-utf8.RuneCountInString(s)))
}

// wrap breaks s into lines of at most n runes on spaces; a longer word gets its own line.
func wrap(s string, n int) []string {
	n = max(n, 20)
	var lines []string
	cur := ""
	for _, word := range strings.Fields(s) {
		switch {
		case cur == "":
			cur = word
		case utf8.RuneCountInString(cur)+1+utf8.RuneCountInString(word) <= n:
			cur += " " + word
		default:
			lines = append(lines, cur)
			cur = word
		}
	}
	return append(lines, cur)
}
