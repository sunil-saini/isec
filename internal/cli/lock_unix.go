//go:build darwin || linux

package cli

import (
	"errors"
	"os"
	"syscall"
)

// tryLock reports false while another process holds f. The lock ends when f is closed, also
// by a crash.
func tryLock(f *os.File) (bool, error) {
	err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
	if errors.Is(err, syscall.EWOULDBLOCK) {
		return false, nil
	}
	return err == nil, err
}
