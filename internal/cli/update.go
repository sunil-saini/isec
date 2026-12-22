package cli

import (
	"bufio"
	"context"
	"fmt"
	"strings"

	"github.com/sunil-saini/isec/internal/execx"
	"github.com/sunil-saini/isec/internal/version"
)

// offerUpdate shows a newer release and, once per release in a terminal, offers to install it.
func offerUpdate(ctx context.Context, r *version.Release, c streams) {
	if r == nil || ctx.Err() != nil {
		return
	}
	fmt.Fprintf(c.err, "  %s\n\n", r)
	if !interactive(c.in) || !interactive(c.err) || !r.FirstAsk() {
		return
	}
	fmt.Fprint(c.err, "  Update now? [y/N] ")
	if !yes(ctx, c) {
		fmt.Fprintln(c.err)
		return
	}
	if err := execx.Attached(ctx, r.Script, c.in, c.out, c.err); err != nil {
		fmt.Fprintf(c.err, "isec: the update failed (%v); try it by hand: %s\n", err, r.Command)
	}
}

// yes stops waiting on Ctrl-C, which a plain read would not notice.
func yes(ctx context.Context, c streams) bool {
	answer := make(chan string, 1)
	go func() {
		line, _ := bufio.NewReader(c.in).ReadString('\n')
		answer <- strings.ToLower(strings.TrimSpace(line))
	}()
	select {
	case <-ctx.Done():
		return false
	case a := <-answer:
		return a == "y" || a == "yes"
	}
}
