package sonar

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/sunil-saini/isec/internal/paths"
)

func stateDir() string { return filepath.Join(paths.Config(), "sonar") }

// PasswordFile holds the admin password isec set on first start.
func PasswordFile() string { return filepath.Join(stateDir(), passwordFile) }

func Token() (string, error) {
	b, err := os.ReadFile(filepath.Join(stateDir(), tokenFile))
	if err != nil || len(strings.TrimSpace(string(b))) == 0 {
		return "", errors.New("no SonarQube token yet")
	}
	return strings.TrimSpace(string(b)), nil
}

func bootstrap(ctx context.Context, log io.Writer) (string, error) {
	// SonarQube wants upper, lower, digit and special characters
	pw := rand.Text() + "dk1#"
	form := url.Values{"login": {"admin"}, "previousPassword": {"admin"}, "password": {pw}}
	if err := post(ctx, "admin:admin", "users/change_password", form, nil); err != nil {
		return "", fmt.Errorf("set admin password (was the server set up outside isec? run: isec sonar purge): %w", err)
	}
	if err := writeState(passwordFile, pw); err != nil {
		return "", err
	}
	var tok struct{ Token string }
	name := fmt.Sprintf("isec-%d", time.Now().Unix())
	if err := post(ctx, "admin:"+pw, "user_tokens/generate", url.Values{"name": {name}}, &tok); err != nil {
		return "", err
	}
	if err := writeState(tokenFile, tok.Token); err != nil {
		return "", err
	}
	fmt.Fprintf(log, "  · sonar: ready at %s (user admin, password in %s)\n", URL(), PasswordFile())
	return tok.Token, nil
}

func writeState(name, value string) error {
	if err := os.MkdirAll(stateDir(), 0o700); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(stateDir(), name), []byte(value+"\n"), 0o600)
}

const (
	coreProfile = "Sonar way core"
	fullProfile = "Sonar way comprehensive"
)

// useFullProfiles undoes SonarQube's default, which leaves most rules off. A default the
// user picked stays, and so does a language with a single "Sonar way".
func useFullProfiles(ctx context.Context, tok string) error {
	var r struct {
		Profiles []struct {
			Name, Language string
			IsDefault      bool
		}
	}
	if err := getJSON(ctx, tok+":", "qualityprofiles/search", nil, &r); err != nil {
		return fmt.Errorf("read the SonarQube quality profiles: %w", err)
	}
	full := map[string]bool{}
	for _, p := range r.Profiles {
		full[p.Language] = full[p.Language] || p.Name == fullProfile
	}
	for _, p := range r.Profiles {
		if !p.IsDefault || p.Name != coreProfile || !full[p.Language] {
			continue
		}
		form := url.Values{"language": {p.Language}, "qualityProfile": {fullProfile}}
		if err := post(ctx, tok+":", "qualityprofiles/set_default", form, nil); err != nil {
			return fmt.Errorf("select the full %s rules: %w", p.Language, err)
		}
	}
	return nil
}
