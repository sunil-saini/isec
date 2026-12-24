package version

import (
	"context"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/sunil-saini/isec/internal/paths"
)

const checkEvery = 24 * time.Hour

// GitHub redirects this page to the newest release's tag; unlike its API, it has no rate limit.
var latestURL = "https://github.com/sunil-saini/isec/releases/latest"

// Release is one newer than this build.
type Release struct {
	Tag     string
	Command string // what to run to update, as shown
	Script  string // the same for sh -c, failing when a download fails
}

func (r *Release) String() string {
	return "isec " + r.Tag + " is available (this is " + Number() + "). Update with:\n    " + r.Command
}

// FirstAsk is true once per release, so a "no" is not asked again. When that can't be
// remembered it is false: no question beats one after every scan.
func (r *Release) FirstAsk() bool {
	file := filepath.Join(paths.Cache(), "update-asked")
	if asked, _ := os.ReadFile(file); string(asked) == r.Tag {
		return false
	}
	return os.WriteFile(file, []byte(r.Tag), 0o644) == nil
}

// Update returns nil when there is no newer release or it can't tell. Builds that aren't a
// release never look.
func Update(ctx context.Context) *Release {
	current := parse(Number())
	if current == nil {
		return nil
	}
	tag := latest(ctx)
	if slices.Compare(parse(tag), current) <= 0 {
		return nil
	}
	exe, _ := os.Executable()
	exe, _ = filepath.EvalSymlinks(exe)
	home, _ := os.UserHomeDir()
	r := &Release{Tag: tag}
	r.Command, r.Script = commands(exe, home, tag)
	return r
}

// commands takes the installer from the release itself, so it installs what was offered.
func commands(exe, home, tag string) (shown, script string) {
	if strings.Contains(exe, "/Caskroom/") {
		// Homebrew by itself refreshes its list only once a day
		c := "brew update && brew upgrade isec && isec plugin install"
		return c, c
	}
	url := "https://raw.githubusercontent.com/sunil-saini/isec/" + tag + "/install.sh"
	sh := "ISEC_VERSION=" + tag + " sh"
	if dir := filepath.Dir(exe); dir != filepath.Join(home, ".local", "bin") {
		sh = "BINDIR='" + strings.ReplaceAll(dir, "'", `'\''`) + "' " + sh
	}
	return "curl -fsSL " + url + " | " + sh, "s=$(curl -fsSL " + url + ") && " + sh + ` -c "$s"`
}

// latest asks GitHub once a day. A failed try counts too, so being offline costs one wait.
func latest(ctx context.Context) string {
	file := filepath.Join(paths.Cache(), "latest-release")
	known, _ := os.ReadFile(file)
	if fi, err := os.Stat(file); err == nil && time.Since(fi.ModTime()) < checkEvery {
		return string(known)
	}
	tag := fetch(ctx)
	if tag == "" {
		tag = string(known)
	}
	if os.MkdirAll(filepath.Dir(file), 0o700) == nil {
		_ = os.WriteFile(file, []byte(tag), 0o644)
	}
	return tag
}

func fetch(ctx context.Context) string {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, latestURL, nil)
	if err != nil {
		return ""
	}
	client := http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		return ""
	}
	resp.Body.Close()
	if tag := path.Base(resp.Header.Get("Location")); parse(tag) != nil {
		return tag
	}
	return ""
}

// parse returns nil for anything but a plain vX.Y.Z.
func parse(v string) []int {
	parts := strings.Split(strings.TrimPrefix(v, "v"), ".")
	if len(parts) != 3 || !strings.HasPrefix(v, "v") {
		return nil
	}
	var out []int
	for _, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil {
			return nil
		}
		out = append(out, n)
	}
	return out
}
