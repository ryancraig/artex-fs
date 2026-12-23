//go:build darwin || freebsd || openbsd || netbsd

package toolguard

import (
	"context"
	"os/exec"
	"strconv"
	"strings"
	"time"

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
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "/bin/ps", "-axo", "pid=,ppid=,pgid=,rss=").Output()
	if err != nil {
		return 0, nil, false
	}
	entries, byPID, rootAlive := parseBSDProcessList(string(out), rootPID, groupID, excludePID)
	if !rootAlive {
		return 0, nil, false
	}
	pids = collectTreePIDs(rootPID, groupID, excludePID, entries)
	for _, pid := range pids {
		total += byPID[pid]
	}
	assert.That(total >= 0, "sampled memory total must be non-negative")
	return total, pids, true
}

func parseBSDProcessList(raw string, rootPID, groupID, excludePID int) (entries []procEntry, byPID map[int]int64, rootAlive bool) {
	assert.That(rootPID > 0, "root PID must be positive")
	assert.That(groupID >= 0, "group ID must be non-negative")
	byPID = make(map[int]int64, 64)
	for _, line := range strings.Split(raw, "\n") {
		f := strings.Fields(line)
		if len(f) < 4 {
			continue
		}
		pid, e1 := strconv.Atoi(f[0])
		ppid, e2 := strconv.Atoi(f[1])
		pgrp, e3 := strconv.Atoi(f[2])
		rssKB, e4 := strconv.ParseInt(f[3], 10, 64)
		if e1 != nil || e2 != nil || e3 != nil || e4 != nil || pid <= 0 {
			continue
		}
		if pid == rootPID || (pgrp == groupID && pid != excludePID) {
			rootAlive = true
		}
		entries = append(entries, procEntry{pid: pid, ppid: ppid, pgrp: pgrp})
		byPID[pid] = rssKB * 1024
	}
	assert.That(byPID != nil, "process memory map must not be nil")
	assert.That(len(byPID) <= len(entries), "unique PID count must not exceed entries")
	return entries, byPID, rootAlive
}
