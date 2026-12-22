// Package version says which build this is, so a bug report can name it.
package version

import (
	"fmt"
	"runtime"
	"runtime/debug"
)

// Set through ldflags by the Makefile and GoReleaser.
var (
	Version = "dev"
	Commit  = ""
	Date    = ""
)

var buildInfo = debug.ReadBuildInfo

// number covers "go install ...@v1.2.3", which sets no ldflags: Go records the version itself.
func number() string {
	if bi, ok := buildInfo(); Version == "dev" && ok && bi.Main.Version != "" && bi.Main.Version != "(devel)" {
		return bi.Main.Version
	}
	return Version
}

// String is what "isec version" prints.
func String() string {
	s := "isec " + number()
	if Commit != "" {
		s += fmt.Sprintf(" (commit %s, %s)", Commit, Date)
	}
	return s + fmt.Sprintf(" %s %s/%s", runtime.Version(), runtime.GOOS, runtime.GOARCH)
}
