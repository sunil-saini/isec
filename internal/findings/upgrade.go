package findings

import (
	"cmp"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// upgrade picks the smallest version that fixes every vuln in fs. Each names a fix per release
// line, such as "4.1.132, 4.2.10". It returns "" when no single version is known to do.
func upgrade(fs []Finding) string {
	var need [][]string
	for _, f := range fs {
		if fixes := splitFixes(f.Fixed); len(fixes) > 0 {
			need = append(need, fixes)
		}
	}
	installed := fs[0].Version
	all := slices.DeleteFunc(slices.Concat(need...), func(v string) bool {
		return compareVersions(v, installed) <= 0 || slices.ContainsFunc(need, func(fixes []string) bool { return !fixedIn(v, fixes) })
	})
	if len(all) == 0 {
		return ""
	}
	return slices.MinFunc(all, compareVersions)
}

func splitFixes(s string) []string {
	out := strings.FieldsFunc(s, func(c rune) bool { return c == ',' || c == ' ' })
	slices.SortFunc(out, compareVersions)
	return out
}

// fixedIn: v has the fix when it is past the newest one, or past an older one in the same
// release line. 2.19.0 lacks what was fixed in 2.18.8 and 2.21.4.
func fixedIn(v string, fixes []string) bool {
	for i := len(fixes) - 1; i >= 0; i-- {
		if compareVersions(v, fixes[i]) < 0 {
			continue
		}
		return i == len(fixes)-1 || sameLine(v, fixes[i], fixes[i+1])
	}
	return false
}

// sameLine: what tells a release line from the next is the first part where their fixes differ.
func sameLine(v, fix, next string) bool {
	a, b, c := versionParts(fix), versionParts(next), versionParts(v)
	for i := 0; i < min(len(a), len(b), len(c)); i++ {
		if a[i] != c[i] {
			return false
		}
		if a[i] != b[i] {
			return true
		}
	}
	return false
}

var versionPart = regexp.MustCompile(`\d+|[a-z]+`)

func versionParts(v string) []string {
	return versionPart.FindAllString(strings.TrimPrefix(strings.ToLower(v), "v"), -1)
}

func compareVersions(a, b string) int {
	x, y := versionParts(a), versionParts(b)
	for i := 0; i < min(len(x), len(y)); i++ {
		if c := comparePart(x[i], y[i]); c != 0 {
			return c
		}
	}
	switch {
	case len(x) > len(y):
		return afterEnd(x[len(y)])
	case len(y) > len(x):
		return -afterEnd(y[len(x)])
	}
	return 0
}

func comparePart(a, b string) int {
	x, errX := strconv.Atoi(a)
	y, errY := strconv.Atoi(b)
	switch {
	case errX == nil && errY == nil:
		return cmp.Compare(x, y)
	case errX == nil:
		return 1
	case errY == nil:
		return -1
	}
	return cmp.Compare(a, b)
}

// afterEnd: 1.0.1 comes after 1.0, but 1.0-rc1 before it.
func afterEnd(part string) int {
	if slices.Contains([]string{"rc", "alpha", "beta", "a", "b", "dev", "pre", "preview", "m", "cr", "snapshot"}, part) {
		return -1
	}
	return 1
}
