// Package findings is the one format every scanner reports in: what a finding is and what
// blocks (findings.go), and how a report is printed (text.go).
package findings

import (
	"cmp"
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strings"
)

type Severity string

const (
	Critical Severity = "CRITICAL"
	High     Severity = "HIGH"
	Medium   Severity = "MEDIUM"
	Low      Severity = "LOW"
	Info     Severity = "INFO"
)

func (s Severity) rank() int {
	switch s {
	case Critical:
		return 4
	case High:
		return 3
	case Medium:
		return 2
	case Low:
		return 1
	}
	return 0
}

func (s Severity) AtLeast(o Severity) bool { return s.rank() >= o.rank() }

// ParseSeverity maps each tool's scale (Sonar's BLOCKER..INFO, grype's "High") onto one.
func ParseSeverity(s string) Severity {
	switch strings.ToUpper(s) {
	case "CRITICAL", "BLOCKER":
		return Critical
	case "HIGH":
		return High
	case "MEDIUM", "MAJOR", "MODERATE":
		return Medium
	case "LOW", "MINOR", "NEGLIGIBLE":
		return Low
	}
	return Info
}

type Category string

const (
	Secret    Category = "secret"
	Code      Category = "code"      // SonarQube issue
	Hotspot   Category = "hotspot"   // SonarQube security hotspot to review
	Vuln      Category = "vuln"      // dependency, image or binary vulnerability
	Misconfig Category = "misconfig" // Dockerfile / Terraform / Kubernetes / GitHub Actions check
)

type Finding struct {
	Tool     string   `json:"tool"`
	Category Category `json:"category"`
	Severity Severity `json:"severity"`
	Rule     string   `json:"rule"`
	Aliases  []string `json:"aliases,omitempty"` // the same vuln in other databases
	Message  string   `json:"message"`
	File     string   `json:"file,omitempty"`
	Line     int      `json:"line,omitempty"`
	Package  string   `json:"package,omitempty"`
	Version  string   `json:"version,omitempty"`
	Fixed    string   `json:"fixed,omitempty"`
	Target   string   `json:"target,omitempty"` // images and lockfiles the vuln was found in
	Blocking bool     `json:"blocking"`
	Changed  bool     `json:"changed,omitempty"` // known to come from this branch; absent when not known
	Sources  []string `json:"sources"`           // runners that reported it

	Malicious bool `json:"malicious,omitempty"` // the package itself is an attack
}

func (f Finding) Location() string {
	switch {
	case f.File != "" && f.Line > 0:
		return fmt.Sprintf("%s:%d", f.File, f.Line)
	case f.File != "":
		return f.File
	case f.Package != "":
		v := f.Package + "@" + f.Version
		if f.Fixed != "" {
			v += " → " + f.Fixed
		}
		return v
	}
	return cmp.Or(f.Target, "whole project")
}

// Policy: secrets, Sonar findings and malicious packages always block; other vulns block from
// HIGH when a fix exists; misconfigurations block from HIGH.
func (f *Finding) Gate() {
	switch f.Category {
	case Secret, Code, Hotspot:
		f.Blocking = true
	case Vuln:
		f.Blocking = f.Malicious || f.Severity.AtLeast(High) && f.Fixed != ""
	case Misconfig:
		f.Blocking = f.Severity.AtLeast(High)
	}
}

// Dedupe merges one problem reported by several tools: a vuln on the same target, or a
// secret that SonarQube found as well.
func Dedupe(in []Finding) []Finding {
	fs := slices.Clone(in)
	// Tools finish in any order; the report should not change with it.
	slices.SortStableFunc(fs, func(a, b Finding) int {
		return cmp.Or(cmp.Compare(a.Tool, b.Tool), slices.Compare(a.Sources, b.Sources))
	})
	out := mergeAll(fs, func(a, b Finding) bool {
		return sameSecret(a, b) || sameSecret(b, a) || a.Target == b.Target && sameVuln(a, b)
	})
	for i := range out {
		out[i].Gate()
	}
	return out
}

// JoinTargets merges a vuln found in several places, such as go.mod and the image built
// from it. One that blocks in only some of them stays apart, so the rest isn't hidden.
func JoinTargets(in []Finding) []Finding {
	return mergeAll(in, func(a, b Finding) bool { return a.Blocking == b.Blocking && sameVuln(a, b) })
}

func mergeAll(in []Finding, same func(a, b Finding) bool) []Finding {
	var out []Finding
	for _, f := range in {
		// f can link entries that had no ID in common until now, so fold in all of them.
		at := -1
		kept := out[:0]
		for _, o := range out {
			switch {
			case !same(o, f) && (at < 0 || !same(o, kept[at])):
				kept = append(kept, o)
			case at < 0:
				o.merge(f)
				at = len(kept)
				kept = append(kept, o)
			default:
				kept[at].merge(o)
			}
		}
		out = kept
		if at < 0 {
			out = append(out, f)
		}
	}
	return out
}

func sameVuln(a, b Finding) bool {
	if a.Category != Vuln || b.Category != Vuln || !samePackage(a.Package, b.Package) || a.Version != b.Version {
		return false
	}
	return slices.ContainsFunc(a.ids(), func(id string) bool { return slices.Contains(b.ids(), id) })
}

// samePackage: Python treats Typing_Extensions and typing-extensions as one name, and scanners
// spell it either way.
func samePackage(a, b string) bool {
	plain := strings.NewReplacer("_", "-", ".", "-")
	return a == b || strings.EqualFold(plain.Replace(a), plain.Replace(b))
}

func sameSecret(secret, sonar Finding) bool {
	return secret.Category == Secret && sonar.Category == Code && strings.HasPrefix(sonar.Rule, "secrets:") &&
		secret.File == sonar.File && secret.Line == sonar.Line
}

func (f Finding) ids() []string { return append([]string{f.Rule}, f.Aliases...) }

// merge folds in another report of the same problem: highest severity, any known fix.
func (f *Finding) merge(o Finding) {
	if o.Category == Secret && f.Category != Secret {
		f.Category, f.Rule, o.Rule = o.Category, o.Rule, f.Rule
		f.Message = o.Message
	}
	f.Changed = f.Changed || o.Changed
	f.Malicious = f.Malicious || o.Malicious
	f.Tool = join(f.Tool, o.Tool, "+")
	f.Target = joinTargets(f.Target, o.Target)
	for _, s := range o.Sources {
		if !slices.Contains(f.Sources, s) {
			f.Sources = append(slices.Clone(f.Sources), s)
		}
	}
	if o.Severity.AtLeast(f.Severity) {
		f.Severity = o.Severity
	}
	if f.Fixed == "" {
		f.Fixed = o.Fixed
	}
	if f.Category == Vuln {
		f.setIDs(append(f.ids(), o.ids()...))
	}
}

// setIDs leads with the CVE, the name most tools and people know a vuln by.
func (f *Finding) setIDs(ids []string) {
	if i := slices.IndexFunc(ids, func(id string) bool { return strings.HasPrefix(id, "CVE-") }); i >= 0 {
		f.Rule = ids[i]
	}
	slices.Sort(ids)
	f.Aliases = slices.DeleteFunc(slices.Compact(ids), func(id string) bool { return id == f.Rule })
}

// ImageFrom starts the Target of an image isec built, followed by its Dockerfile.
const ImageFrom = "image from "

// joinTargets puts files first: that is where a fix goes, and the image follows from it.
func joinTargets(a, b string) string {
	parts := strings.Split(join(a, b, ", "), ", ")
	parts = slices.DeleteFunc(parts, func(p string) bool { return p == "" })
	var files, images []string
	for _, p := range parts {
		if strings.HasPrefix(p, ImageFrom) {
			images = append(images, p)
		} else {
			files = append(files, p)
		}
	}
	return strings.Join(append(files, images...), ", ")
}

// join adds the parts of b that a lacks.
func join(a, b, sep string) string {
	parts := strings.Split(a, sep)
	for _, p := range strings.Split(b, sep) {
		if !slices.Contains(parts, p) {
			parts = append(parts, p)
		}
	}
	return strings.Join(parts, sep)
}

// byRisk orders findings of the same severity.
var byRisk = []Category{Secret, Vuln, Misconfig, Hotspot, Code}

func Sort(fs []Finding) {
	slices.SortStableFunc(fs, func(a, b Finding) int {
		if a.Blocking != b.Blocking {
			if a.Blocking {
				return -1
			}
			return 1
		}
		return cmp.Or(
			cmp.Compare(b.Severity.rank(), a.Severity.rank()),
			cmp.Compare(slices.Index(byRisk, a.Category), slices.Index(byRisk, b.Category)),
			cmp.Compare(a.Tool, b.Tool),
			cmp.Compare(a.File, b.File),
			cmp.Compare(a.Line, b.Line),
			cmp.Compare(a.Package, b.Package),
		)
	})
}

func list[T any](s []T) []T {
	if s == nil {
		return []T{}
	}
	return s
}

// Status states
const (
	Ran     = "ran"
	Skipped = "skipped"
	Errored = "error"
)

// Report modes
const (
	ModeFull    = "full"
	ModeChanged = "changed"
)

type Status struct {
	Tool    string `json:"tool"`
	State   string `json:"state"`
	Detail  string `json:"detail,omitempty"`
	Count   int    `json:"count"`
	Blocked int    `json:"blocking"`
}

type Report struct {
	Version  string    `json:"version"` // of isec
	Repo     string    `json:"repo"`
	Root     string    `json:"root"`
	Saved    string    `json:"report,omitempty"` // file this report is saved in
	Kinds    []string  `json:"kinds"`
	Mode     string    `json:"mode"`
	Base     string    `json:"base,omitempty"`
	Tools    []Status  `json:"tools"`
	Findings []Finding `json:"findings"`
	Extra    []string  `json:"notes,omitempty"`

	width int // widest line Text drew, so Footer's rule matches
}

func (r *Report) Blocking() int {
	n := 0
	for _, f := range r.Findings {
		if f.Blocking {
			n++
		}
	}
	return n
}

func (r *Report) Errors() int {
	n := 0
	for _, t := range r.Tools {
		if t.State == Errored {
			n++
		}
	}
	return n
}

// JSON writes empty lists as [], since readers may not expect null.
func (r *Report) JSON(w io.Writer) error {
	c := *r
	c.Kinds, c.Tools, c.Findings = list(r.Kinds), list(r.Tools), list(r.Findings)
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(&c)
}
