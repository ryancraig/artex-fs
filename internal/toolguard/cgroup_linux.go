//go:build linux

package toolguard

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/infrashift/lantern/internal/assert"
)

// CgroupV2Available reports whether the process can create per-command Linux
// cgroup v2 directories with a memory or PID controller.
func CgroupV2Available() bool {
	dir, ctrls := probeCgroupV2()
	assert.That(dir == "" || len(ctrls) > 0, "valid cgroup parent must expose controllers")
	assert.That(len(ctrls) == 0 || dir != "", "controllers require non-empty parent dir")
	return dir != "" && len(ctrls) > 0
}

func probeCgroupV2() (parentDir string, controllers map[string]bool) {
	candidates := candidateCgroupParents()
	prefix := fmt.Sprintf("lantern-probe-%d-", os.Getpid())
	assert.That(prefix != "", "cgroup probe prefix must not be empty")
	for _, dir := range candidates {
		ctrls := readSubtreeControllers(dir)
		if !ctrls["memory"] && !ctrls["pids"] {
			continue
		}
		probeDir, err := os.MkdirTemp(dir, prefix)
		if err != nil {
			continue
		}
		control := "pids.max"
		if ctrls["memory"] {
			control = "memory.max"
		}
		werr := writeRootFile(probeDir, control, []byte("max"))
		removeDirQuiet(probeDir)
		if werr == nil {
			assert.That(dir != "", "probed cgroup parent must not be empty")
			assert.That(ctrls["memory"] || ctrls["pids"], "probed cgroup must have memory or pids")
			return dir, ctrls
		}
	}
	return "", nil
}

func candidateCgroupParents() []string {
	b, err := readRootFile("/proc/self", "cgroup")
	if err != nil {
		return nil
	}
	var rel string
	for _, line := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(line, "0::") {
			rel = strings.TrimSpace(strings.TrimPrefix(line, "0::"))
			break
		}
	}
	if rel == "" {
		return nil
	}
	const cgRoot = "/sys/fs/cgroup"
	selfDir := filepath.Join(cgRoot, rel)
	if !pathWithin(cgRoot, selfDir) {
		return nil
	}
	// Never place a child in a sibling cgroup. That escapes the container's
	// current memory and PID limits. Operators may pick an outer subtree explicitly.
	if parent := os.Getenv(EnvToolCgroupParent); parent != "" {
		parent = filepath.Clean(parent)
		if pathWithin(cgRoot, parent) && pathWithin(parent, selfDir) {
			assert.That(parent != "", "explicit cgroup parent must not be empty")
			assert.That(pathWithin(cgRoot, parent), "explicit cgroup parent must stay under cgRoot")
			return []string{parent}
		}
	}
	assert.That(selfDir != "", "self cgroup directory must not be empty")
	assert.That(pathWithin(cgRoot, selfDir), "self cgroup directory must stay under cgRoot")
	return []string{selfDir}
}

func pathWithin(parent, child string) bool {
	assert.That(parent != "", "parent path must not be empty")
	assert.That(child != "", "child path must not be empty")
	rel, err := filepath.Rel(parent, child)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, "../")
}

func readSubtreeControllers(dir string) map[string]bool {
	assert.That(dir != "", "cgroup directory must not be empty")
	b, err := readRootFile(dir, "cgroup.subtree_control")
	if err != nil {
		return nil
	}
	m := map[string]bool{}
	for _, f := range strings.Fields(string(b)) {
		m[f] = true
	}
	assert.That(m != nil, "controller map must not be nil")
	assert.That(len(m) <= len(b)+1, "controller count must not exceed payload length")
	return m
}

func readRootFile(dir, name string) (data []byte, err error) {
	assert.That(dir != "", "root dir must not be empty")
	assert.That(name != "", "root file name must not be empty")
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer func() {
		assert.That(root != nil, "opened os.Root must not be nil")
		if cerr := root.Close(); cerr != nil && err == nil {
			err = cerr
		}
	}()
	return root.ReadFile(name)
}

func writeRootFile(dir, name string, data []byte) (err error) {
	assert.That(dir != "", "root dir must not be empty")
	assert.That(name != "", "root file name must not be empty")
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer func() {
		assert.That(root != nil, "opened os.Root must not be nil")
		if cerr := root.Close(); cerr != nil && err == nil {
			err = cerr
		}
	}()
	return root.WriteFile(name, data, 0o600)
}

func removeDirQuiet(dir string) {
	assert.That(dir != "", "directory path must not be empty")
	assert.That(filepath.IsAbs(dir), "cgroup directory path must be absolute")
	if err := os.Remove(dir); err != nil {
		_ = err
	}
}

type cgroupScope struct {
	dir     string
	fd      int
	active  bool
	hasPids bool
}

func newCgroupScope(limitBytes int64, pidsLimit int) *cgroupScope {
	if limitBytes <= 0 && pidsLimit <= 0 {
		return nil
	}
	parentDir, ctrls := probeCgroupV2()
	if parentDir == "" || (limitBytes > 0 && !ctrls["memory"]) ||
		(limitBytes <= 0 && !ctrls["pids"]) {
		return nil
	}
	dir, err := os.MkdirTemp(parentDir, fmt.Sprintf("lantern-cmd-%d-", os.Getpid()))
	if err != nil {
		return nil
	}
	assert.That(dir != "", "created cgroup scope dir must not be empty")
	if !configureCgroupLimits(dir, limitBytes, pidsLimit, ctrls["pids"]) {
		removeDirQuiet(dir)
		return nil
	}
	scope := openCgroupScope(dir)
	if scope == nil {
		removeDirQuiet(dir)
		return nil
	}
	scope.hasPids = ctrls["pids"]
	assert.That(scope.fd >= 0 && scope.dir == dir, "opened cgroup scope must hold valid fd and dir")
	return scope
}

func configureCgroupLimits(dir string, limitBytes int64, pidsLimit int, hasPids bool) bool {
	assert.That(dir != "", "cgroup dir must not be empty")
	if limitBytes > 0 {
		if err := writeRootFile(dir, "memory.max", []byte(strconv.FormatInt(limitBytes, 10))); err != nil {
			return false
		}
		// Best effort on kernels without swap limits. Group-wide OOM
		// kills prevent sibling workers from survival after a kill.
		if err := writeRootFile(dir, "memory.oom.group", []byte("1")); err != nil {
			_ = err
		}
		if err := writeRootFile(dir, "memory.swap.max", []byte("0")); err != nil {
			_ = err
		}
	}
	if pidsLimit > 0 && hasPids {
		if err := writeRootFile(dir, "pids.max", []byte(strconv.Itoa(pidsLimit))); err != nil {
			_ = err
		}
	}
	assert.That(limitBytes > 0 || pidsLimit > 0, "at least one cgroup limit must be configured")
	return true
}

func openCgroupScope(dir string) *cgroupScope {
	if dir == "" {
		return nil
	}
	assert.That(dir != "", "cgroup scope dir must not be empty")
	fd, err := syscall.Open(dir, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil
	}
	assert.That(fd >= 0, "opened cgroup directory fd must be non-negative")
	return &cgroupScope{dir: dir, fd: fd}
}

func startCommand(cmd *exec.Cmd, scope *cgroupScope) (*exec.Cmd, error) {
	assert.That(cmd != nil, "cmd must not be nil")
	if scope == nil {
		err := cmd.Start()
		return cmd, err
	}
	assert.That(scope.fd >= 0, "cgroup scope fd must be open before start")
	// Start works once per Cmd. Copy the command and syscall attributes
	// so a failed clone3 can fall back to normal exec.
	isolated := *cmd
	var attr syscall.SysProcAttr
	if cmd.SysProcAttr != nil {
		attr = *cmd.SysProcAttr
	}
	attr.UseCgroupFD, attr.CgroupFD = true, scope.fd
	isolated.SysProcAttr = &attr
	err := isolated.Start()
	if err == nil {
		scope.active = true
		assert.That(scope.active, "started cgroup scope must be marked active")
		return &isolated, nil
	}
	if isCgroupAttachUnavailable(err) {
		cmdErr := cmd.Start()
		return cmd, cmdErr
	}
	return &isolated, err
}

func isCgroupAttachUnavailable(err error) bool {
	assert.That(err != nil, "cgroup start error must not be nil")
	unavailableErrs := []error{
		syscall.ENOSYS, syscall.EINVAL, syscall.EPERM,
		syscall.EACCES, syscall.EBUSY, syscall.EOPNOTSUPP,
	}
	assert.That(len(unavailableErrs) == 6, "unavailable cgroup error list must be complete")
	for _, unavailable := range unavailableErrs {
		if errors.Is(err, unavailable) {
			return true
		}
	}
	return false
}

func (s *cgroupScope) CloseFD() {
	if s == nil || s.fd < 0 {
		return
	}
	assert.That(s.fd >= 0, "cgroup fd must be open before close")
	if err := syscall.Close(s.fd); err != nil {
		_ = err
	}
	s.fd = -1
	assert.That(s.fd == -1, "closed cgroup fd must be reset to -1")
}

func (s *cgroupScope) Kill() {
	if s == nil || s.dir == "" {
		return
	}
	assert.That(s.dir != "", "cgroup dir must not be empty")
	assert.That(filepath.IsAbs(s.dir), "cgroup dir must be absolute")
	// Linux >= 5.14: atomic cgroup kill.
	if err := writeRootFile(s.dir, "cgroup.kill", []byte("1")); err == nil {
		return
	}
	// Fallback for older kernels: SIGKILL every PID in cgroup.procs.
	if b, err := readRootFile(s.dir, "cgroup.procs"); err == nil {
		for _, f := range strings.Fields(string(b)) {
			if pid, perr := strconv.Atoi(f); perr == nil && pid > 0 {
				if kerr := syscall.Kill(pid, syscall.SIGKILL); kerr != nil {
					_ = kerr
				}
			}
		}
	}
}

func (s *cgroupScope) OOMKilled() bool {
	if s == nil || s.dir == "" {
		return false
	}
	assert.That(s.dir != "", "cgroup dir must not be empty")
	assert.That(filepath.IsAbs(s.dir), "cgroup dir must be absolute")
	b, err := readRootFile(s.dir, "memory.events")
	if err != nil {
		return false
	}
	return parseCgroupMemoryEventsOOM(b)
}

func (s *cgroupScope) Cleanup() {
	if s == nil {
		return
	}
	s.CloseFD()
	assert.That(s.fd == -1, "cgroup fd must be closed before cleanup")
	if s.dir == "" {
		return
	}
	assert.That(filepath.IsAbs(s.dir), "cgroup cleanup dir must be absolute")
	s.Kill()
	for i := range 4 {
		if err := os.Remove(s.dir); err == nil || os.IsNotExist(err) {
			return
		}
		time.Sleep(time.Duration(i+1) * 15 * time.Millisecond)
	}
}
