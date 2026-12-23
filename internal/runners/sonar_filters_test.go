package runners

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestSonarFilters(t *testing.T) {
	for body, want := range map[string]struct{ only, skip, note string }{
		"": {},
		"sonar.host.url=http://evil\nsonar.test.exclusions=a\n#sonar.exclusions=b\nsonar.exclusions=\n": {},
		"# list \\\nsonar.exclusions = docs/**, \\\r\n   main.go\r\n":                                   {skip: ",docs/**,main.go", note: "sonar-project.properties leaves out docs/**, main.go"},
		"sonar.inclusions: src/**\nsonar.exclusions=src/gen/**\n":                                       {"src/**", ",src/gen/**", "sonar-project.properties checks only src/** and leaves out src/gen/**"},
	} {
		e := newEnv(t, true)
		if err := os.WriteFile(filepath.Join(e.Repo.Root, sonarProperties), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		f, err := readSonarFilters(e.Repo.Root)
		if err != nil || f.note() != want.note {
			t.Errorf("%q: %q %v", body, f.note(), err)
		}
		args := scannerArgs(e, "k", "/h", f)
		if !slices.Contains(args, "-Dsonar.exclusions=**/*_test.go,**/vendor/**,**/node_modules/**,**/testdata/**,**/.terraform/**,**/.venv/**,**/venv/**"+want.skip) {
			t.Errorf("%q: args = %v", body, args)
		}
		if slices.Contains(args, "-Dsonar.inclusions="+want.only) != (want.only != "") {
			t.Errorf("%q: inclusions wrong: %v", body, args)
		}
	}
	if f, err := readSonarFilters(t.TempDir()); err != nil || f.note() != "" {
		t.Errorf("no file: %+v %v", f, err)
	}
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, sonarProperties), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := readSonarFilters(dir); err == nil {
		t.Error("unreadable file: no error")
	}
}
