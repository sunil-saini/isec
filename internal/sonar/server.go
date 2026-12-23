// Package sonar runs the local SonarQube: server.go starts and stops it, setup.go prepares
// it on first start, api.go talks to it.
package sonar

import (
	"context"
	_ "embed"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/sunil-saini/isec/internal/execx"
	"github.com/sunil-saini/isec/internal/tools"
)

//go:embed compose.yaml
var composeTemplate string

var composeFile = strings.NewReplacer("SONARQUBE_IMAGE", tools.SonarQube, "POSTGRES_IMAGE", tools.Postgres).Replace(composeTemplate)

const (
	Project = "isec-sonar"
	Network = Project + "_scan"

	tokenFile    = "token"
	passwordFile = "admin-password"
)

// Variables so tests needn't wait minutes for a server to start.
var (
	startPoll    = 5 * time.Second
	startTimeout = 10 * time.Minute
)

func compose(ctx context.Context, args ...string) (execx.Result, error) {
	dir := stateDir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return execx.Result{}, err
	}
	f := filepath.Join(dir, "compose.yaml")
	if err := os.WriteFile(f, []byte(composeFile), 0o600); err != nil {
		return execx.Result{}, err
	}
	return execx.Run(ctx, dir, "docker", append([]string{"compose", "-p", Project, "-f", f}, args...)...)
}

func Status(ctx context.Context) string {
	st, _ := running(ctx)
	return st
}

func running(ctx context.Context) (status, version string) {
	var s struct{ Status, Version string }
	if err := getJSON(ctx, "", "system/status", nil, &s); err != nil {
		return "down", ""
	}
	return strings.ToLower(s.Status), s.Version
}

var imageVersion = regexp.MustCompile(`:([\d.]+)`)

// shipped is the SonarQube version this isec starts.
func shipped() string { return imageVersion.FindStringSubmatch(tools.SonarQube)[1] }

// older compares versions like 26.12.0.136340. One it can't read is never older.
func older(a, b string) bool {
	x, y := numbers(a), numbers(b)
	return x != nil && y != nil && slices.Compare(x, y) < 0
}

func numbers(v string) []int {
	var out []int
	for _, p := range strings.Split(v, ".") {
		n, err := strconv.Atoi(p)
		if err != nil {
			return nil
		}
		out = append(out, n)
	}
	return out
}

// Up starts the server, waits until it serves, and on first start replaces admin/admin
// and stores a token. A server from before an isec upgrade moves to the new version; a
// newer one stays, since its database can't go back. Safe to call before every scan;
// returns the token.
func Up(ctx context.Context, log io.Writer) (string, error) {
	status, version := running(ctx)
	outdated := status == "up" && older(version, shipped())
	switch {
	case outdated:
		fmt.Fprintf(log, "  · sonar: moving the local SonarQube from %s to %s, keeping its analyses (takes a few minutes)\n", version, shipped())
	case status != "up":
		fmt.Fprintln(log, "  · sonar: starting local SonarQube (first start pulls images, takes a few minutes)")
	}
	started := status != "up" || outdated
	if !started && !isolated(ctx) {
		fmt.Fprintln(log, "  · sonar: restarting the local SonarQube without internet access, keeping its analyses")
		started = true
	}
	if started {
		if err := start(ctx, log); err != nil {
			return "", err
		}
	}
	tok, err := Token()
	if err == nil && !started {
		return tok, nil
	}
	if err != nil {
		if tok, err = bootstrap(ctx, log); err != nil {
			return "", err
		}
	}
	return tok, useFullProfiles(ctx, tok)
}

// isolated: a server started by isec 0.1.2 or older has no scan network yet.
func isolated(ctx context.Context) bool {
	res, err := execx.Run(ctx, "", "docker", "network", "inspect", Network)
	return err == nil && res.Code == 0
}

func start(ctx context.Context, log io.Writer) error {
	res, err := compose(ctx, "up", "-d", "--quiet-pull")
	if err != nil {
		return err
	}
	if res.Code != 0 {
		return fmt.Errorf("docker compose up: %s", execx.Tail(res.Stderr, 3))
	}
	deadline := time.Now().Add(startTimeout)
	migrating := false
	for {
		st := Status(ctx)
		if st == "up" {
			return nil
		}
		// A newer image on an existing database serves nothing until told to migrate it.
		if st == "db_migration_needed" && !migrating {
			fmt.Fprintln(log, "  · sonar: upgrading the database for the new SonarQube version")
			if err := post(ctx, "", "system/migrate_db", nil, nil); err != nil {
				return fmt.Errorf("upgrade the SonarQube database: %w", err)
			}
			migrating = true
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("SonarQube did not come up in %s: docker compose -p %s logs sonarqube", startTimeout, Project)
		}
		if err := exited(ctx); err != nil {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(startPoll):
		}
	}
}

// exited fails fast when a container died during start-up, with the end of its log.
func exited(ctx context.Context) error {
	res, err := compose(ctx, "ps", "-a", "--status", "exited", "--format", "{{.Name}}")
	if err != nil || res.Code != 0 {
		return nil
	}
	for _, name := range strings.Fields(string(res.Stdout)) {
		logs, _ := execx.Run(ctx, "", "docker", "logs", "--tail", "5", name)
		msg := execx.Tail(append(logs.Stdout, logs.Stderr...), 3)
		switch {
		case strings.Contains(msg, "database files are incompatible with server"):
			msg = "its data is from another Postgres version. Start afresh with isec sonar purge (deletes every local analysis)"
		case strings.Contains(msg, "No space left on device"):
			msg = "Docker's disk is full (docker system df; free space in Docker Desktop settings or with docker builder prune)"
		}
		return fmt.Errorf("%s exited during start-up: %s", name, msg)
	}
	return nil
}

func Down(ctx context.Context) error {
	res, err := compose(ctx, "stop")
	if err == nil && res.Code != 0 {
		err = errors.New(execx.Tail(res.Stderr, 3))
	}
	return err
}

// Purge removes the containers and volumes: every analysis and the admin password go.
func Purge(ctx context.Context) error {
	res, err := compose(ctx, "down", "-v")
	if err == nil && res.Code != 0 {
		return errors.New(execx.Tail(res.Stderr, 3))
	}
	if err != nil {
		return err
	}
	_ = os.Remove(filepath.Join(stateDir(), tokenFile))
	_ = os.Remove(PasswordFile())
	return nil
}
