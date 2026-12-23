//go:build linux

package toolguard

import (
	"os"
	"path/filepath"
	"strconv"

	"github.com/infrashift/lantern/internal/assert"
)

func watchdogAvailable() bool { return true }

// readProcessTreeMemory samples the command's descendants and group.
// For background commands, it omits the guard helper PID.
func readProcessTreeMemory(rootPID, groupID, excludePID int) (total int64, pids []int, ok bool) {
	if rootPID <= 0 {
		return 0, nil, false
	}
	assert.That(rootPID > 0, "root PID must be positive")
	procRoot, err := os.OpenRoot("/proc")
	if err != nil {
		return 0, nil, false
	}
	defer func() {
		assert.That(procRoot != nil, "opened proc root must not be nil")
		if cerr := procRoot.Close(); cerr != nil {
			_ = cerr
		}
	}()
	entries, rootAlive := readLinuxProcEntries(procRoot, rootPID, groupID, excludePID)
	if !rootAlive {
		return 0, nil, false
	}
	pids = collectTreePIDs(rootPID, groupID, excludePID, entries)
	assert.That(len(pids) >= 1, "live process tree must include at least root PID")
	total, ok = sumLinuxProcMemory(procRoot, pids)
	assert.That(total >= 0, "sampled memory total must be non-negative")
	return total, pids, ok
}

func readLinuxProcEntries(procRoot *os.Root, rootPID, groupID, excludePID int) (entries []procEntry, rootAlive bool) {
	assert.That(procRoot != nil, "proc root must not be nil")
	assert.That(rootPID > 0, "root PID must be positive")
	assert.That(groupID >= 0, "group ID must be non-negative")
	dirs, err := os.ReadDir("/proc")
	if err != nil {
		return nil, false
	}
	entries = make([]procEntry, 0, len(dirs))
	for _, d := range dirs {
		if !d.IsDir() {
			continue
		}
		pid, perr := strconv.Atoi(d.Name())
		if perr != nil || pid <= 0 {
			continue
		}
		statBytes, rerr := procRoot.ReadFile(filepath.Join(d.Name(), "stat"))
		if rerr != nil {
			continue
		}
		ppid, pgrp, ok := parseProcStat(statBytes)
		if !ok {
			continue
		}
		if pid == rootPID || (pgrp == groupID && pid != excludePID) {
			rootAlive = true
		}
		entries = append(entries, procEntry{pid: pid, ppid: ppid, pgrp: pgrp})
	}
	assert.That(len(entries) <= len(dirs), "parsed entries must not exceed /proc entries")
	return entries, rootAlive
}

func sumLinuxProcMemory(procRoot *os.Root, pids []int) (total int64, anyRead bool) {
	assert.That(procRoot != nil, "proc root must not be nil")
	for _, pid := range pids {
		if pid <= 0 {
			continue
		}
		pidStr := strconv.Itoa(pid)
		b, err := procRoot.ReadFile(filepath.Join(pidStr, "status"))
		if err != nil {
			continue
		}
		if n, ok := parseProcStatusBytes(b); ok {
			total += n
			anyRead = true
		}
	}
	assert.That(total >= 0, "summed Linux process memory must be non-negative")
	assert.That(anyRead || total == 0, "unreadable process tree must report zero memory")
	return total, anyRead
}
