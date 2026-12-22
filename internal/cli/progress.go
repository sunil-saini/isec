package cli

import (
	"fmt"
	"io"
	"slices"
	"sync"
	"time"

	"github.com/sunil-saini/isec/internal/findings"
)

type task struct {
	name  string
	start time.Time
}

var spin = []string{"⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"}

// progress is the scan's log: every runner writes through it, and on a terminal it keeps a
// spinner line naming what still runs below the log, redrawn around each write.
type progress struct {
	mu      sync.Mutex
	w       io.Writer
	st      findings.Style
	began   time.Time
	nameW   int
	running []task
	frame   int
	shown   bool
	stop    chan struct{}
	ticker  sync.WaitGroup
}

func newProgress(w io.Writer, st findings.Style) *progress {
	p := &progress{w: w, st: st, began: time.Now(), stop: make(chan struct{})}
	if st.Live() {
		p.ticker.Go(func() {
			t := time.NewTicker(100 * time.Millisecond)
			defer t.Stop()
			for {
				select {
				case <-p.stop:
					return
				case <-t.C:
					p.mu.Lock()
					p.frame++
					p.redraw()
					p.mu.Unlock()
				}
			}
		})
	}
	return p
}

func (p *progress) Write(b []byte) (int, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.clear()
	n, err := p.w.Write(b)
	p.redraw()
	return n, err
}

func (p *progress) start(name string) time.Time {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := time.Now()
	p.running = append(p.running, task{name, now})
	p.redraw()
	return now
}

func (p *progress) done(name string, start time.Time, failed bool) {
	mark := p.st.Green("✓")
	if failed {
		mark = p.st.Red("✗")
	}
	took := p.st.Dim(time.Since(start).Round(time.Second).String())
	p.finish(name, p.w, fmt.Sprintf("  %s %-*s %s", mark, p.nameW, name, took))
}

// finish replaces a running name with its last line, written to w.
func (p *progress) finish(name string, w io.Writer, line string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.running = slices.DeleteFunc(p.running, func(t task) bool { return t.name == name })
	p.clear()
	fmt.Fprintln(w, line)
	p.redraw()
}

// close stops the spinner and wipes its line.
func (p *progress) close() {
	close(p.stop)
	p.ticker.Wait()
	p.mu.Lock()
	p.clear()
	p.mu.Unlock()
}

func (p *progress) clear() {
	if p.shown {
		fmt.Fprint(p.w, "\r\x1b[2K")
		p.shown = false
	}
}

func (p *progress) redraw() {
	if !p.st.Live() || len(p.running) == 0 {
		p.clear()
		return
	}
	p.clear()
	// one name only: the scanner running longest, which is what the wait is on
	cur := p.running[0]
	fmt.Fprintf(p.w, "  %s %-*s %s", p.st.Cyan(spin[p.frame%len(spin)]), p.nameW, cur.name,
		p.st.Dim(time.Since(cur.start).Round(time.Second).String()))
	p.shown = true
}
