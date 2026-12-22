//go:build darwin || linux

package findings

import (
	"os"
	"syscall"
	"unsafe"
)

// ttyWidth asks the kernel for the terminal's columns; COLUMNS is a shell variable that
// child processes usually don't inherit.
func ttyWidth() int {
	for _, f := range []*os.File{os.Stdout, os.Stderr} {
		var ws struct{ row, col, x, y uint16 }
		_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, f.Fd(), uintptr(syscall.TIOCGWINSZ), uintptr(unsafe.Pointer(&ws)))
		if errno == 0 && ws.col > 0 {
			return int(ws.col)
		}
	}
	return 0
}
