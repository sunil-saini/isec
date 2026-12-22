package runners

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestChangedPackages(t *testing.T) {
	root := t.TempDir()
	for _, d := range []string{"internal/a", "internal/b", "tools/x/sub"} {
		if err := os.MkdirAll(filepath.Join(root, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	mods := []string{".", "tools/x"}
	changed := []string{"main.go", "internal/a/a.go", "internal/a/a_test.go", "internal/b/README.md",
		"internal/gone/g.go", "internal/a/testdata/f.go", "tools/x/sub/s.go", "tools/x/x.go"}

	if got, want := changedPackages(root, mods, ".", changed), []string{".", "./internal/a"}; !slices.Equal(got, want) {
		t.Errorf("root module: got %v, want %v", got, want)
	}
	if got, want := changedPackages(root, mods, "tools/x", changed), []string{"./sub", "."}; !slices.Equal(got, want) {
		t.Errorf("nested module: got %v, want %v", got, want)
	}
}
