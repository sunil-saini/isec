package runners

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/sunil-saini/isec/internal/execx"
	"github.com/sunil-saini/isec/internal/findings"
	"github.com/sunil-saini/isec/internal/paths"
	"github.com/sunil-saini/isec/internal/repo"
	"github.com/sunil-saini/isec/internal/sonar"
	"github.com/sunil-saini/isec/internal/tools"
)

var Sonar = Runner{
	Name: "sonar",
	Skip: needDocker,
	Run:  runSonar,
}

// Variables so tests needn't wait on a real compute engine.
var (
	taskPoll    = 500 * time.Millisecond
	taskTimeout = 5 * time.Minute
	scanTimeout = 20 * time.Minute // normally about a minute
)

func runSonar(ctx context.Context, e *Env) ([]findings.Finding, string, error) {
	filters, err := readSonarFilters(e.Repo.Root)
	if err != nil {
		return nil, "", err
	}
	tok, err := sonar.Up(ctx, e.Log)
	if err != nil {
		return nil, "", err
	}
	key := e.Repo.ID()
	testNote := goTests(ctx, e)

	scanwork := e.file("scannerwork")
	_ = os.RemoveAll(scanwork)
	home := filepath.Join(paths.Cache(), "sonar-scanner") // plugin cache shared by every repo
	if err := os.MkdirAll(home, 0o700); err != nil {
		return nil, "", err
	}
	if err := runScanner(ctx, e, tok, scannerArgs(e, key, home, filters)); err != nil {
		return nil, "", err
	}
	if err := waitTask(ctx, filepath.Join(scanwork, "report-task.txt")); err != nil {
		return nil, "", err
	}
	fs, issuesErr := sonarIssues(ctx, key)
	hs, hotspotsErr := sonarHotspots(ctx, key)
	fs = append(fs, hs...)
	if err := errors.Join(issuesErr, hotspotsErr); err != nil {
		return fs, "", err
	}
	detail := sonarSummary(ctx, e, key)
	for _, note := range []string{testNote, filters.note()} {
		if note != "" {
			detail += " · " + note
		}
	}
	return fs, detail, nil
}

func scannerName(key string) string { return fmt.Sprintf("isec-scanner-%s-%d", key, os.Getpid()) }

func runScanner(ctx context.Context, e *Env, tok string, args []string) error {
	limited, cancel := context.WithTimeout(ctx, scanTimeout)
	defer cancel()
	// Docker copies the token from its environment: as an argument, other users of the machine could read it.
	res, err := execx.Run(execx.WithEnv(limited, "SONAR_TOKEN="+tok), e.Repo.Root, "docker", args...)
	if err == nil && res.Code == 0 {
		return nil
	}
	if limited.Err() != nil && ctx.Err() == nil {
		// Killing the docker command leaves its container running
		_, _ = execx.Run(ctx, "", "docker", "rm", "-f", scannerName(e.Repo.ID()))
		return fmt.Errorf("sonar-scanner: stopped, not finished after %s; run the scan again", scanTimeout)
	}
	if err != nil {
		return err
	}
	return fmt.Errorf("sonar-scanner: %s", execx.Tail(append(res.Stdout, res.Stderr...), 4))
}

func scannerArgs(e *Env, key, home string, filters sonarFilters) []string {
	tests := testGlobs(e.Repo)
	skip := slices.Concat(tests, []string{"**/vendor/**", "**/node_modules/**", "**/testdata/**", "**/.terraform/**", "**/.venv/**", "**/venv/**"}, filters.skip)
	args := append([]string{"run", "--rm", "--name", scannerName(key), "--network", sonar.Network,
		"--user", fmt.Sprintf("%d:%d", os.Getuid(), os.Getgid()),
		"-v", e.Work + ":/scanwork", "-v", home + ":/sonarhome",
		"-e", "SONAR_HOST_URL=http://sonarqube:9000", "-e", "SONAR_TOKEN", "-e", "SONAR_USER_HOME=/sonarhome",
	}, repoMounts(e)...)
	args = append(args, tools.SonarScanner,
		// The rest of the repo's sonar-project.properties is for its team's server, and could send the token through a proxy
		"-Dproject.settings=/dev/null",
		"-Dsonar.projectKey="+key, "-Dsonar.projectName="+e.Repo.Name,
		"-Dsonar.sources=.", "-Dsonar.tests=.",
		"-Dsonar.exclusions="+strings.Join(skip, ","),
		"-Dsonar.test.inclusions="+strings.Join(tests, ","),
		"-Dsonar.working.directory=/scanwork/scannerwork",
		"-Dsonar.sourceEncoding=UTF-8", "-Dsonar.log.level=WARN",
	)
	if len(filters.only) > 0 {
		args = append(args, "-Dsonar.inclusions="+strings.Join(filters.only, ","))
	}
	if e.Repo.NoGit {
		args = append(args, "-Dsonar.scm.disabled=true")
	} else {
		// SCM on so git-ignored files (.env and the like) stay out of the analysis
		args = append(args, "-Dsonar.scm.provider=git",
			// In Java: the scanner's own git processes can freeze under emulation on Apple Silicon
			"-Dsonar.scm.use.blame.algorithm=GIT_FILES_BLAME")
	}
	if dirs := javaClasses(e.Repo); len(dirs) > 0 {
		args = append(args, "-Dsonar.java.binaries="+strings.Join(dirs, ","))
	}
	if cov, rep := reportPaths(e); cov != "" {
		args = append(args, "-Dsonar.go.coverage.reportPaths="+cov, "-Dsonar.go.tests.reportPaths="+rep)
	}
	return args
}

// javaClasses lists the compiled classes a build left behind; with them SonarQube knows the
// types and finds more.
func javaClasses(r *repo.Repo) []string {
	var out []string
	for _, m := range r.JavaModules {
		for _, d := range []string{"target/classes", "build/classes/java/main", "build/classes/kotlin/main"} {
			dir := filepath.Join(m, d)
			if exists(filepath.Join(r.Root, dir)) && !strings.Contains(dir, ",") {
				out = append(out, dir)
			}
		}
	}
	return out
}

func testGlobs(r *repo.Repo) []string {
	var g []string
	if r.Has(repo.Go) {
		g = append(g, "**/*_test.go")
	}
	if r.Has(repo.Python) {
		g = append(g, "**/test_*.py", "**/*_test.py", "**/tests/**", "**/conftest.py")
	}
	if r.Has(repo.Java) {
		g = append(g, "**/src/test/**")
	}
	if len(g) == 0 {
		g = []string{"**/*_test.*"}
	}
	return g
}

func waitTask(ctx context.Context, taskFile string) error {
	b, err := os.ReadFile(taskFile)
	if err != nil {
		return fmt.Errorf("scanner wrote no report-task.txt: %w", err)
	}
	var id string
	sc := bufio.NewScanner(strings.NewReader(string(b)))
	for sc.Scan() {
		if v, ok := strings.CutPrefix(sc.Text(), "ceTaskId="); ok {
			id = v
		}
	}
	deadline := time.Now().Add(taskTimeout)
	for time.Now().Before(deadline) {
		var t struct {
			Task struct{ Status, ErrorMessage string }
		}
		if err := sonar.Get(ctx, "ce/task", url.Values{"id": {id}}, &t); err != nil {
			return err
		}
		switch t.Task.Status {
		case "SUCCESS":
			return nil
		case "FAILED", "CANCELED":
			return errors.New("analysis " + strings.ToLower(t.Task.Status) + ": " + t.Task.ErrorMessage)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(taskPoll):
		}
	}
	return fmt.Errorf("analysis still pending after %s", taskTimeout)
}
