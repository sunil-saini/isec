// Package execx runs other programs, in a way tests can fake.
package execx

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"strings"
	"time"
)

type Result struct {
	Stdout, Stderr []byte
	Code           int
}

// Run and LookPath are variables so tests can stand in for docker, go and friends.
var (
	Run      = Exec
	Attached = Shell
	LookPath = exec.LookPath
)

type envKey struct{}

// WithEnv adds variables, as NAME=value, to the commands run with this context and no others.
func WithEnv(ctx context.Context, env ...string) context.Context {
	return context.WithValue(ctx, envKey{}, env)
}

// Exec never fails on a non-zero exit: scanners use exit codes for "found something".
func Exec(ctx context.Context, dir string, name string, args ...string) (Result, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Dir = dir
	cmd.WaitDelay = 5 * time.Second // a killed command's own children can hold its output open
	if env, ok := ctx.Value(envKey{}).([]string); ok {
		cmd.Env = append(cmd.Environ(), env...)
	}
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	err := cmd.Run()
	r := Result{Stdout: out.Bytes(), Stderr: errb.Bytes()}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		r.Code = ee.ExitCode()
		return r, nil
	}
	if err != nil {
		return r, fmt.Errorf("%s: %w", name, err)
	}
	return r, nil
}

// Shell runs a script on the user's terminal, so it can show progress and ask questions.
func Shell(ctx context.Context, script string, in io.Reader, out, err io.Writer) error {
	cmd := exec.CommandContext(ctx, "/bin/sh", "-c", script)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = in, out, err
	return cmd.Run()
}

func Have(name string) bool {
	_, err := LookPath(name)
	return err == nil
}

// Tail keeps error output short enough for a one-line status.
func Tail(b []byte, n int) string {
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, " | ")
}
