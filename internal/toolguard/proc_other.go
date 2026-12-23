//go:build !linux && !darwin && !freebsd && !openbsd && !netbsd

package toolguard

func watchdogAvailable() bool { return false }

func readProcessTreeMemory(_, _, _ int) (bytes int64, pids []int, ok bool) {
	return 0, nil, false
}
