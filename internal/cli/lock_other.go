//go:build !darwin && !linux

package cli

import "os"

func tryLock(*os.File) (bool, error) { return true, nil }
