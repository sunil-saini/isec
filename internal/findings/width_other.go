//go:build !darwin && !linux

package findings

func ttyWidth() int { return 0 }
