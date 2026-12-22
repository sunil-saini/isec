package cli

import (
	"bytes"
	"context"
	"errors"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sunil-saini/isec/internal/findings"
	"github.com/sunil-saini/isec/internal/runners"
)

func TestLockReports(t *testing.T) {
	poll := lockPoll
	lockPoll = time.Millisecond
	t.Cleanup(func() { lockPoll = poll })
	work := t.TempDir()
	var log bytes.Buffer
	first, err := lockReports(context.Background(), work, &log)
	if err != nil || log.Len() != 0 {
		t.Fatalf("free lock: %v %s", err, &log)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	if _, err := lockReports(ctx, work, &log); !errors.Is(err, context.DeadlineExceeded) || strings.Count(log.String(), "another scan") != 1 {
		t.Errorf("held lock: %v\n%s", err, &log)
	}
	first.Close()
	again, err := lockReports(context.Background(), work, &log)
	if err != nil {
		t.Fatalf("after release: %v", err)
	}
	again.Close()
	if _, err := lockReports(context.Background(), filepath.Join(work, "missing"), &log); err == nil {
		t.Error("no folder: no error")
	}
}

func TestScansOfOneRepoTakeTurns(t *testing.T) {
	root := newRepo(t)
	fakeExec(t)
	var running, overlaps atomic.Int32
	r := fakeRunner("gitleaks")
	r.Run = func(context.Context, *runners.Env) ([]findings.Finding, string, error) {
		if running.Add(1) > 1 {
			overlaps.Add(1)
		}
		time.Sleep(50 * time.Millisecond)
		running.Add(-1)
		return nil, "", nil
	}
	useRunners(t, r)
	done := make(chan int, 2)
	for range 2 {
		go func() {
			var out, errb bytes.Buffer
			done <- run(context.Background(), []string{"scan", "--full", root}, streams{out: &out, err: &errb, in: strings.NewReader("")})
		}()
	}
	if a, b := <-done, <-done; a != 0 || b != 0 || overlaps.Load() != 0 {
		t.Errorf("codes %d %d, overlaps %d", a, b, overlaps.Load())
	}
}
