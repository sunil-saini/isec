package repo

import (
	"regexp"
	"testing"
)

func TestID(t *testing.T) {
	image := regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*$`)
	seen := map[string]bool{}
	for _, r := range []Repo{{Name: "api", Root: "/a/api"}, {Name: "api", Root: "/b/api"}, {Name: "_My..Repo_ x", Root: "/c"}, {Name: "é", Root: "/d"}} {
		id := r.ID()
		if !image.MatchString(id) || seen[id] || id != r.ID() {
			t.Errorf("%s at %s: %q", r.Name, r.Root, id)
		}
		seen[id] = true
	}
}

func TestParseDiff(t *testing.T) {
	diff := "diff --git a/a.go b/a.go\n--- a/a.go\n+++ b/a.go\n@@ -3,0 +4,2 @@\n+x\n+y\n@@ -10 +12 @@\n-z\n+w\n" +
		"diff --git a/gone.go b/gone.go\n--- a/gone.go\n+++ /dev/null\n@@ -1,3 +0,0 @@\n"
	got := map[string][]Span{}
	parseDiff(diff, got)
	r := &Repo{Changed: got}
	for _, c := range []struct {
		file string
		line int
		want bool
	}{{"a.go", 4, true}, {"a.go", 5, true}, {"a.go", 6, false}, {"a.go", 12, true}, {"a.go", 0, true}, {"gone.go", 1, false}, {"b.go", 1, false}} {
		if r.Touched(c.file, c.line) != c.want {
			t.Errorf("Touched(%s, %d) = %v", c.file, c.line, !c.want)
		}
	}
	if len(got["gone.go"]) != 0 {
		t.Errorf("deleted file has spans: %v", got["gone.go"])
	}
}
