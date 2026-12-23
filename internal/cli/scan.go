package cli

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"

	"github.com/sunil-saini/isec/internal/execx"
	"github.com/sunil-saini/isec/internal/findings"
	"github.com/sunil-saini/isec/internal/paths"
	"github.com/sunil-saini/isec/internal/repo"
	"github.com/sunil-saini/isec/internal/runners"
	"github.com/sunil-saini/isec/internal/version"
)

// session is one scan of one repo: the runners it picked and what they reported.
type session struct {
	opts     opts
	repo     *repo.Repo
	env      *runners.Env
	log      io.Writer
	progress *progress
	lock     io.Closer

	mu       sync.Mutex
	statuses map[string]findings.Status
	found    []findings.Finding
}

func scan(ctx context.Context, args []string, c streams) int {
	o, dir, err := parse(args, c.err)
	if err != nil {
		return 2
	}
	s, err := newSession(ctx, o, dir, c.err)
	if err != nil {
		fmt.Fprintln(c.err, "isec:", findings.Clean(err.Error()))
		return 2
	}
	defer s.lock.Close()
	update := make(chan *version.Release, 1)
	go func() {
		if o.jsonOut {
			update <- nil
			return
		}
		update <- version.Update(ctx)
	}()
	s.banner()
	s.runAll(ctx)
	s.progress.close()
	code := s.finish(s.report(), c.out)
	s.lock.Close() // the update question may wait long for an answer
	offerUpdate(ctx, <-update, c)
	return code
}

func newSession(ctx context.Context, o opts, dir string, log io.Writer) (*session, error) {
	r, err := repo.Open(ctx, dir)
	if err != nil {
		return nil, err
	}
	if r.NoGit {
		// No branch to compare with, and the code may be a download: go test would run it.
		o.full, o.noTests = true, true
	}
	if o.dockerfile != "" {
		if err := checkDockerfile(r.Root, o.dockerfile); err != nil {
			return nil, err
		}
	}
	if !o.full {
		asked := o.base != ""
		if !asked {
			o.base = repo.DefaultBase(ctx, r.Root)
		}
		if err := r.LoadChanged(ctx, o.base); err != nil {
			return nil, err
		}
		if !asked && len(r.Changed) == 0 {
			// Comparing would check next to nothing and still say clean
			o.full, o.unchanged = true, true
		}
	}
	work := filepath.Join(paths.Cache(), "reports", r.ID())
	// Private: it holds the findings and a copy of the image.
	if err := os.MkdirAll(work, 0o700); err != nil {
		return nil, err
	}
	lock, err := lockReports(ctx, work, log)
	if err != nil {
		return nil, err
	}
	p := newProgress(log, findings.StyleFor(log))
	env := &runners.Env{Repo: r, Full: o.full, Work: work, NoTests: o.noTests, Log: p, Docker: dockerUp(ctx)}
	return &session{opts: o, repo: r, env: env, log: p, progress: p, lock: lock, statuses: map[string]findings.Status{}}, nil
}

func (s *session) selected() []runners.Runner {
	only, skip := commaSet(s.opts.only), commaSet(s.opts.skip)
	var out []runners.Runner
	for _, rn := range registry() {
		if (len(only) == 0 || only[rn.Name]) && !skip[rn.Name] {
			out = append(out, rn)
		}
	}
	return out
}

// runAll runs the repo scanners concurrently; the image ones wait for the build, and the
// build waits for gitleaks and trivy-fs, which share RepoMount with it and are quick.
func (s *session) runAll(ctx context.Context) {
	var wg, repoScans sync.WaitGroup
	var imageRunners []runners.Runner
	for _, rn := range s.selected() {
		if isImageRunner(rn.Name) {
			imageRunners = append(imageRunners, rn)
			continue
		}
		mounts := rn.Name == runners.Gitleaks.Name || rn.Name == runners.TrivyFS.Name
		if mounts {
			repoScans.Add(1)
		}
		wg.Go(func() {
			if mounts {
				defer repoScans.Done()
			}
			s.run(ctx, rn)
		})
	}
	wg.Go(func() { s.runImage(ctx, imageRunners, &repoScans) })
	wg.Wait()
}

func (s *session) run(ctx context.Context, rn runners.Runner) {
	if reason := rn.Skip(s.env); reason != "" {
		s.record(findings.Status{Tool: rn.Name, State: findings.Skipped, Detail: reason}, nil)
		return
	}
	if rn.Bin != "" && !execx.Have(rn.Bin) {
		s.record(findings.Status{Tool: rn.Name, State: findings.Skipped, Detail: rn.Bin + " not installed (isec doctor)"}, nil)
		return
	}
	start := s.progress.start(rn.Name)
	fs, detail, err := rn.Run(ctx, s.env)
	st := findings.Status{Tool: rn.Name, State: findings.Ran, Detail: detail}
	if err != nil {
		st.State, st.Detail = findings.Errored, err.Error()
	}
	s.progress.done(rn.Name, start, err != nil)
	s.record(st, fs)
}

func (s *session) record(st findings.Status, fs []findings.Finding) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.statuses[st.Tool] = st
	for i := range fs {
		fs[i].Sources = []string{st.Tool}
	}
	s.found = append(s.found, fs...)
}
