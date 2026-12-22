package cli

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"
)

// lockPoll is a variable so tests needn't wait for it.
var lockPoll = 500 * time.Millisecond

// lockReports waits until no other scan uses this repo's report folder: two at once, such as
// a push hook and an agent, would overwrite each other's files. Close the result to let go.
func lockReports(ctx context.Context, work string, log io.Writer) (io.Closer, error) {
	f, err := os.OpenFile(filepath.Join(work, "lock"), os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	for told := false; ; told = true {
		ok, err := tryLock(f)
		if ok {
			return f, nil
		}
		if err != nil {
			f.Close()
			return nil, fmt.Errorf("lock %s: %w", f.Name(), err)
		}
		if !told {
			fmt.Fprintln(log, "isec: another scan of this repo is running; waiting for it to finish")
		}
		select {
		case <-ctx.Done():
			f.Close()
			return nil, ctx.Err()
		case <-time.After(lockPoll):
		}
	}
}
