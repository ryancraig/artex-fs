//go:build linux

package server

import (
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/infrashift/lantern/internal/assert"
)

const maxCgroupDepth = 64

func systemMetricsSnapshot(s *Server) systemMetricsResponse {
	assert.That(s != nil, "server must not be nil")
	use, limit, cpuOK := cgroupCPU()
	cpuPct := s.computeCPUPercent(use, limit, cpuOK)
	memoryDirs := cgroupControllerDirs("memory")
	memoryLimit := cgroupLimit(memoryDirs, "memory.max", "memory.limit_in_bytes")
	pidsLimit := cgroupLimit(cgroupControllerDirs("pids"), "pids.max", "pids.max")
	memUsed, memOK := cgroupMemoryUsage(memoryDirs)
	memTotal := memoryLimit
	if memOK && memTotal == 0 {
		memTotal = hostMemoryTotal()
	}
	root, data := diskMetric("/"), diskMetric(s.dataDir)
	if data.TotalBytes == 0 {
		data = root
	}
	limits := toolResourceLimits()
	limits.ContainerMemoryLimitBytes = memoryLimit
	limits.ContainerMemoryBounded = memoryLimit > 0
	limits.ContainerPidsLimit = pidsLimit
	assert.That(cpuPct >= 0, "cpu percent must be non-negative")
	return systemMetricsResponse{
		Scope: "container", Supported: true, Timestamp: time.Now().UTC(), Container: cpuOK || memOK,
		CPU:      metricValue{Percent: clampPercent(cpuPct)},
		Memory:   metricValue{UsedBytes: memUsed, TotalBytes: memTotal, Percent: percent(memUsed, memTotal)},
		Disk:     root,
		DataDisk: data,
		Limits:   limits,
	}
}

func (s *Server) computeCPUPercent(use uint64, limit float64, cpuOK bool) float64 {
	assert.That(s != nil, "server must not be nil")
	if !cpuOK {
		return 0
	}
	now := time.Now()
	cpuPct := 0.0
	s.metricsMu.Lock()
	if !s.lastCPUAt.IsZero() && use >= s.lastCPUUse && limit > 0 {
		elapsed := now.Sub(s.lastCPUAt).Seconds()
		if elapsed > 0 {
			cpuPct = float64(use-s.lastCPUUse) / 1e6 / elapsed / limit * 100
		}
	}
	s.lastCPUUse, s.lastCPUAt = use, now
	s.metricsMu.Unlock()
	assert.That(cpuPct >= 0, "computed cpu percent must be non-negative")
	return cpuPct
}

func readFileInDir(dir, name string) ([]byte, error) {
	assert.That(dir != "" && name != "", "dir and file name must not be empty")
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	data, readErr := root.ReadFile(name)
	if closeErr := root.Close(); closeErr != nil && readErr == nil {
		return nil, closeErr
	}
	return data, readErr
}

func cgroupCPU() (use uint64, limit float64, ok bool) {
	for _, dir := range []string{"/sys/fs/cgroup", "/sys/fs/cgroup/cpu"} {
		use, ok = parseCgroupCPUUsage(dir)
		if !ok {
			continue
		}
		limit = parseCgroupCPULimit(dir)
		assert.That(limit > 0, "cpu limit must be positive")
		return use, limit, true
	}
	return 0, 0, false
}

func parseCgroupCPUUsage(dir string) (uint64, bool) {
	assert.That(dir != "", "cgroup directory must not be empty")
	b, err := readFileInDir(dir, "cpu.stat")
	if err != nil {
		return 0, false
	}
	var use uint64
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Fields(line)
		if len(f) == 2 && f[0] == "usage_usec" {
			if parsed, parseErr := strconv.ParseUint(f[1], 10, 64); parseErr == nil {
				use = parsed
			}
		}
	}
	return use, use > 0
}

func parseCgroupCPULimit(dir string) float64 {
	limit := float64(runtime.NumCPU())
	q, err := readFileInDir(dir, "cpu.max")
	if err != nil {
		return limit
	}
	f := strings.Fields(string(q))
	if len(f) != 2 || f[0] == "max" {
		return limit
	}
	quota, qErr := strconv.ParseFloat(f[0], 64)
	period, pErr := strconv.ParseFloat(f[1], 64)
	if qErr == nil && pErr == nil && period > 0 && quota > 0 {
		limit = quota / period
	}
	assert.That(limit > 0, "cpu limit must remain positive")
	return limit
}

type controllerDirs struct {
	root string
	leaf string
	v2   bool
}

func cgroupControllerDirs(controller string) controllerDirs {
	assert.That(controller != "", "controller name must not be empty")
	const mount = "/sys/fs/cgroup"
	data, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		return controllerDirs{}
	}
	for _, line := range strings.Split(string(data), "\n") {
		f := strings.SplitN(line, ":", 3)
		if len(f) != 3 || !strings.HasPrefix(f[2], "/") {
			continue
		}
		if f[0] == "0" && f[1] == "" {
			return controllerDirs{root: mount, leaf: filepath.Join(mount, filepath.Clean(f[2])), v2: true}
		}
		if strings.Contains(","+f[1]+",", ","+controller+",") {
			root := filepath.Join(mount, controller)
			return controllerDirs{root: root, leaf: filepath.Join(root, filepath.Clean(f[2]))}
		}
	}
	return controllerDirs{}
}

func cgroupMemoryUsage(d controllerDirs) (uint64, bool) {
	if d.leaf == "" {
		return 0, false
	}
	name := "memory.usage_in_bytes"
	if d.v2 {
		name = "memory.current"
	}
	n, err := readUintInDir(d.leaf, name)
	return n, err == nil
}

// cgroupLimit returns the smallest finite limit from leaf to mount root.
func cgroupLimit(d controllerDirs, v2Name, v1Name string) uint64 {
	assert.That(v2Name != "" && v1Name != "", "cgroup file names must not be empty")
	if d.leaf == "" {
		return 0
	}
	name := v1Name
	if d.v2 {
		name = v2Name
	}
	var limit uint64
	dir := d.leaf
	for depth := 0; depth < maxCgroupDepth; depth++ {
		n, err := readUintInDir(dir, name)
		// v1 uses a large page-aligned sentinel to mark unlimited memory.
		if err == nil && n > 0 && (d.v2 || name != "memory.limit_in_bytes" || n < 1<<62) && (limit == 0 || n < limit) {
			limit = n
		}
		parent := filepath.Dir(dir)
		if dir == d.root || dir == parent {
			return limit
		}
		dir = parent
	}
	return limit
}

func hostMemoryTotal() uint64 {
	b, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Fields(line)
		if len(f) >= 2 && f[0] == "MemTotal:" {
			n, parseErr := strconv.ParseUint(f[1], 10, 64)
			if parseErr != nil {
				return 0
			}
			return n * 1024
		}
	}
	return 0
}

func readUintInDir(dir, name string) (uint64, error) {
	b, err := readFileInDir(dir, name)
	if err != nil {
		return 0, err
	}
	return strconv.ParseUint(strings.TrimSpace(string(b)), 10, 64)
}

func diskMetric(path string) metricValue {
	var st syscall.Statfs_t
	if path == "" || syscall.Statfs(path, &st) != nil || st.Bsize <= 0 {
		return metricValue{}
	}
	bsize := uint64(st.Bsize)
	total, free := st.Blocks*bsize, st.Bavail*bsize
	used := total - free
	return metricValue{UsedBytes: used, TotalBytes: total, Percent: percent(used, total)}
}

func percent(used, total uint64) float64 {
	if total == 0 {
		return 0
	}
	return clampPercent(float64(used) / float64(total) * 100)
}

func clampPercent(v float64) float64 {
	if v < 0 {
		return 0
	}
	if v > 100 {
		return 100
	}
	return v
}
