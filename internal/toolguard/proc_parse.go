package toolguard

import (
	"bytes"
	"strconv"
	"strings"

	"github.com/infrashift/lantern/internal/assert"
)

type procEntry struct {
	pid  int
	ppid int
	pgrp int
}

// collectTreePIDs returns every PID in rootPID's process group or
// every descendant of rootPID and that process group.
func collectTreePIDs(rootPID, groupID, excludePID int, entries []procEntry) []int {
	if rootPID <= 0 {
		return nil
	}
	assert.That(rootPID > 0, "root PID must be positive")
	children := make(map[int][]int, len(entries))
	seen := map[int]bool{rootPID: true}
	queue := []int{rootPID}
	for _, e := range entries {
		if e.pid <= 0 {
			continue
		}
		children[e.ppid] = append(children[e.ppid], e.pid)
		if e.pgrp == groupID && e.pid != excludePID && !seen[e.pid] {
			seen[e.pid] = true
			queue = append(queue, e.pid)
		}
	}
	for i := 0; i < len(queue); i++ {
		cur := queue[i]
		for _, ch := range children[cur] {
			if !seen[ch] {
				seen[ch] = true
				queue = append(queue, ch)
			}
		}
	}
	assert.That(len(queue) >= 1 && queue[0] == rootPID, "tree PID list must start with root PID")
	assert.That(len(queue) == len(seen), "tree PID list must have no duplicates")
	return queue
}

// parseProcStat parses Linux /proc/<pid>/stat and returns (ppid, pgrp, ok).
// The process name in parentheses can contain spaces or ')', so the parser
// finds the last ')' before it splits the rest of the fields.
func parseProcStat(data []byte) (ppid, pgrp int, ok bool) {
	idx := bytes.LastIndexByte(data, ')')
	if idx < 0 || idx+2 >= len(data) {
		return 0, 0, false
	}
	assert.That(idx >= 0, "closing parenthesis index must be non-negative")
	assert.That(idx < len(data), "closing parenthesis index must be in bounds")
	fields := strings.Fields(string(data[idx+1:]))
	// fields[0] = state, fields[1] = ppid, fields[2] = pgrp
	if len(fields) < 3 {
		return 0, 0, false
	}
	pp, err1 := strconv.Atoi(fields[1])
	pg, err2 := strconv.Atoi(fields[2])
	if err1 != nil || err2 != nil {
		return 0, 0, false
	}
	assert.That(len(fields) >= 3, "parsed stat fields must include ppid and pgrp")
	return pp, pg, true
}

// parseProcStatusBytes parses Linux /proc/<pid>/status and returns
// (VmRSS + VmSwap) in bytes.
func parseProcStatusBytes(data []byte) (memBytes int64, ok bool) {
	var rssKB, swapKB int64
	var sawRSS bool
	for _, line := range strings.Split(string(data), "\n") {
		switch {
		case strings.HasPrefix(line, "VmRSS:"):
			if v, parsed := parseKBField(line); parsed {
				rssKB = v
				sawRSS = true
			}
		case strings.HasPrefix(line, "VmSwap:"):
			if v, parsed := parseKBField(line); parsed {
				swapKB = v
			}
		}
	}
	if !sawRSS {
		return 0, false
	}
	assert.That(rssKB >= 0, "parsed VmRSS must be non-negative")
	assert.That(swapKB >= 0, "parsed VmSwap must be non-negative")
	total := (rssKB + swapKB) * 1024
	assert.That(total >= 0, "computed memory bytes must be non-negative")
	return total, true
}

func parseKBField(line string) (kb int64, ok bool) {
	f := strings.Fields(line)
	if len(f) < 2 {
		return 0, false
	}
	assert.That(len(f) >= 2, "KB field line must have at least two tokens")
	n, err := strconv.ParseInt(f[1], 10, 64)
	if err != nil || n < 0 {
		return 0, false
	}
	assert.That(n >= 0, "KB field must be non-negative")
	return n, true
}

// parseCgroupMemoryEventsOOM reports whether a Linux cgroup v2 memory.events
// payload shows any kernel OOM kill event.
func parseCgroupMemoryEventsOOM(data []byte) bool {
	for _, line := range strings.Split(string(data), "\n") {
		f := strings.Fields(line)
		if len(f) == 2 && f[0] == "oom_kill" {
			assert.That(f[0] == "oom_kill", "matched memory.events key must be oom_kill")
			if n, err := strconv.ParseInt(f[1], 10, 64); err == nil && n > 0 {
				assert.That(n > 0, "positive oom_kill count must trigger OOM result")
				return true
			}
		}
	}
	return false
}
