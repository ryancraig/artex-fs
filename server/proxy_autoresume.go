package server

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/infrashift/lantern/agent"
)

const (
	settingProxyReconnectMax      = "proxy_reconnect_max_attempts"
	settingProxyReconnectInterval = "proxy_reconnect_interval_seconds"
	defaultProxyReconnectMax      = 5
	defaultProxyReconnectInterval = 30
)

// isProxyFailure is for LLM and planner errors. Such an error has no trusted
// sign that it came from the global target proxy. Keep this check narrow on
// purpose: plain EOF, reset, and refused errors go to the model_error retry
// path.
func isProxyFailure(err error) bool {
	if err == nil {
		return false
	}
	s := strings.ToLower(err.Error())
	for _, part := range []string{"proxyconnect", "proxy connection", "proxy error", "proxy handshake", "socks handshake", "failed to connect to proxy", "connect to proxy"} {
		if strings.Contains(s, part) {
			return true
		}
	}
	return false
}

// isGlobalProxyDialFailure is only for the MITM upstream callback. That
// callback is on the path of the configured global proxy. The server still
// probes the saved proxy before it pauses a task. So a RequestError of the
// target cannot pause tasks while the proxy itself works.
func isGlobalProxyDialFailure(err error) bool {
	if err == nil {
		return false
	}
	s := strings.ToLower(err.Error())
	for _, part := range []string{"proxyconnect", "proxy connection", "proxy error", "proxy handshake", "socks", "connect to proxy", "upstream proxy", "connection refused", "connection reset", "network is unreachable", "broken pipe", "unexpected eof", "eof"} {
		if strings.Contains(s, part) {
			return true
		}
	}
	return false
}

type proxyReconnectSupervisor struct {
	mu   sync.Mutex
	wake chan struct{}
}

type proxyReconnectGuard struct {
	generation   uint64
	attempt      int
	checkAttempt bool
}

func (s *Server) snapshotProxyReconnectGuards(checkAttempt bool) map[string]proxyReconnectGuard {
	return s.snapshotProxyReconnectGuardsWithExhausted(checkAttempt, false)
}

func (s *Server) snapshotProxyReconnectGuardsWithExhausted(checkAttempt, includeExhausted bool) map[string]proxyReconnectGuard {
	guards := make(map[string]proxyReconnectGuard)
	if s == nil || s.m == nil {
		return guards
	}
	for _, t := range s.m.List() {
		st := t.lifecycleSnapshot()
		if st.PauseReason != "paused_by_proxy" {
			continue
		}
		if st.ReconnectExhausted && !includeExhausted {
			continue
		}
		guards[t.ID] = proxyReconnectGuard{
			generation:   st.ReconnectGeneration,
			attempt:      st.ReconnectAttempt,
			checkAttempt: checkAttempt,
		}
	}
	return guards
}

func proxyReconnectGuardMatches(st taskLifecycleState, guard proxyReconnectGuard) bool {
	return st.PauseReason == "paused_by_proxy" && st.ReconnectGeneration == guard.generation &&
		(!guard.checkAttempt || st.ReconnectAttempt == guard.attempt)
}

func (s *Server) ensureProxySupervisor() {
	s.proxyReconnect.mu.Lock()
	if s.proxyReconnect.wake == nil {
		s.proxyReconnect.wake = make(chan struct{}, 1)
		go s.runProxyReconnect(s.ctx)
	}
	s.proxyReconnect.mu.Unlock()
}

func (s *Server) signalProxySupervisor() {
	s.ensureProxySupervisor()
	select {
	case s.proxyReconnect.wake <- struct{}{}:
	default:
	}
}

func (s *Server) proxyReconnectConfig() (int, time.Duration) {
	maxAttempts := defaultProxyReconnectMax
	interval := defaultProxyReconnectInterval
	if s == nil || s.m == nil || s.m.pg == nil {
		return maxAttempts, time.Duration(interval) * time.Second
	}
	maxAttempts = s.proxyReconnectSetting(settingProxyReconnectMax, defaultProxyReconnectMax)
	interval = s.proxyReconnectSetting(settingProxyReconnectInterval, defaultProxyReconnectInterval)
	return maxAttempts, time.Duration(interval) * time.Second
}

// proxyReconnectSetting gives the positive integer setting key, or def when
// the setting is not set or not valid. A failed read goes to the log.
func (s *Server) proxyReconnectSetting(key string, def int) int {
	v, ok, err := s.m.pg.GetSetting(key)
	if err != nil {
		log.Printf("[proxy] read setting %s: %v", key, err)
	}
	if !ok {
		return def
	}
	value := def
	if n, scanErr := fmt.Sscanf(strings.TrimSpace(v), "%d", &value); scanErr != nil || n != 1 || value <= 0 {
		return def
	}
	return value
}

func (s *Server) runProxyProbe(ctx context.Context, proxyRaw, caPEMPath string, probes []string, timeout time.Duration) egressProbeResult {
	if s != nil && s.proxyProbe != nil {
		return s.proxyProbe(ctx, proxyRaw, caPEMPath, probes, timeout)
	}
	return probeEgress(ctx, proxyRaw, caPEMPath, probes, timeout)
}

func (s *Server) handleProxyFailure(taskID string, cause error) {
	if strings.TrimSpace(s.m.GlobalProxy()) == "" {
		return
	}
	if s.handleProxyPoolFailure(serverContext(s), cause) {
		return
	}
	if probe := s.runProxyProbe(s.ctx, s.m.GlobalProxy(), "", s.m.egressProbes(), 10*time.Second); probe.OK {
		return
	}
	s.pauseProxyTask(serverContext(s), taskID, cause)
}

func (s *Server) pauseProxyTask(ctx context.Context, taskID string, cause error) {
	if strings.TrimSpace(s.m.GlobalProxy()) == "" {
		return
	}
	maxAttempts, interval := s.proxyReconnectConfig()
	now := time.Now().Add(interval).Unix()
	lastError := truncateProxyError(cause)
	transitioned, err := s.m.ApplyProxyPauseWithCallback(ctx, taskID, func() {
		if s.engine != nil {
			s.engine.Pause(taskID, agent.AbortPausedByProxy)
		}
		if t, ok := s.m.Task(taskID); ok {
			t.updateLifecycle(func(st *taskLifecycleState) {
				// A good admit step clears the counters of the last round.
				// This change starts a new round. So the reset and the saved
				// proxy pause happen as one step, with a new
				// ReconnectGeneration.
				st.ReconnectGeneration++
				st.ReconnectAttempt = 0
				st.ReconnectMax = maxAttempts
				st.ReconnectNextAt = now
				st.ReconnectExhausted = false
				st.ReconnectLastError = lastError
			})
		}
	})
	if err != nil {
		log.Printf("[proxy] pause task %s: %v", taskID, err)
		return
	}
	if !transitioned {
		// No change means that the task was already paused (possibly by a
		// user, a schedule, or the last proxy try). Keep its reason and
		// reconnect state exactly as they are.
		return
	}
	s.cancelTaskChat(taskID, agent.AbortChatPausedWithTask)
	s.ensureProxySupervisor()
	s.signalProxySupervisor()
}

func (s *Server) handleProxyTrafficFailure(cause error) {
	if s.handleProxyPoolFailure(serverContext(s), cause) {
		return
	}
	if !isGlobalProxyDialFailure(cause) || strings.TrimSpace(s.m.GlobalProxy()) == "" {
		return
	}
	// Probe the saved global proxy itself before a pause. A MITM RequestError
	// can also come from a failure of the target, and that must not pause a
	// task.
	if probe := probeEgress(context.Background(), s.m.GlobalProxy(), "", s.m.egressProbes(), 10*time.Second); probe.OK {
		return
	}
	for _, t := range s.m.List() {
		st := t.lifecycleSnapshot()
		if isTerminalStatus(st.Status) || st.Paused || s.engine.IsDeleting(t.ID) {
			continue
		}
		s.pauseProxyTask(serverContext(s), t.ID, cause)
	}
}

func (s *Server) handleProxyToolFailure(ctx context.Context, cause error) {
	if s.handleProxyPoolFailure(ctx, cause) {
		return
	}
	if !isGlobalProxyDialFailure(cause) || strings.TrimSpace(s.m.GlobalProxy()) == "" {
		return
	}
	// The probe does not use the cancel of the tool context, so a stopped tool
	// call cannot make the probe fail.
	if probe := probeEgress(context.WithoutCancel(ctx), s.m.GlobalProxy(), "", s.m.egressProbes(), 10*time.Second); probe.OK {
		return
	}
	if info := agent.RunInfoFrom(ctx); info.TaskID > 0 {
		s.pauseProxyTask(ctx, fmt.Sprint(info.TaskID), cause)
	}
}

func truncateProxyError(err error) string {
	if err == nil {
		return ""
	}
	s := maskSecrets(err.Error())
	if len(s) > 240 {
		return s[:240] + "…"
	}
	return s
}

func (s *Server) runProxyReconnect(ctx context.Context) {
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()
	for ctx.Err() == nil {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.proxyReconnectTick(ctx)
		case <-s.proxyReconnect.wake:
			s.proxyReconnectTick(ctx)
		}
	}
}

func (s *Server) proxyReconnectTick(ctx context.Context) {
	if strings.TrimSpace(s.m.GlobalProxy()) == "" {
		// A clear of the runtime route is a good change to a direct route.
		// Use the ReconnectGeneration gate again, so only valid proxy pauses
		// that are not exhausted resume.
		s.proxyReconnectSuccess(ctx)
		return
	}
	if s.m.proxyPool != nil && len(s.m.proxyPoolEntries()) > 0 {
		// A pool tick can verify the active route or switch to another
		// available member. If it can do neither, keep the original #106 loop
		// for each task: tries, backoff, and a stop after the last try. This
		// is mainly for an old pool with one member.
		outcome := s.proxyPoolTickCtx(ctx)
		if outcome.confirmed || outcome.switched {
			return
		}
	}
	now := time.Now().Unix()
	maxAttempts, interval := s.proxyReconnectConfig()
	for _, t := range s.m.List() {
		if s.proxyReconnectTaskTick(ctx, t, now, maxAttempts, interval) {
			return
		}
	}
}

// proxyReconnectTaskTick does one reconnect try for a task that waits for the
// proxy. It returns true when the probe worked, so the tick must stop.
func (s *Server) proxyReconnectTaskTick(ctx context.Context, t *Task, now int64, maxAttempts int, interval time.Duration) bool {
	st := t.lifecycleSnapshot()
	if isTerminalStatus(st.Status) {
		clearProxyReconnectState(t)
		return false
	}
	if st.PauseReason != "paused_by_proxy" || st.ReconnectExhausted || (st.ReconnectNextAt > 0 && st.ReconnectNextAt > now) {
		return false
	}
	attempt := st.ReconnectAttempt + 1
	round := st.ReconnectGeneration
	if !claimProxyReconnectAttempt(t, st, attempt, maxAttempts) {
		return false
	}
	res := s.runProxyProbe(ctx, s.m.GlobalProxy(), "", s.m.egressProbes(), 10*time.Second)
	if res.OK {
		s.proxyReconnectSuccessWithGuards(ctx, map[string]proxyReconnectGuard{
			t.ID: {generation: round, attempt: attempt, checkAttempt: true},
		}, nil)
		return true
	}
	err := res.Error
	exhausted := attempt >= maxAttempts
	next := time.Now().Add(interval).Unix()
	t.updateLifecycle(func(v *taskLifecycleState) {
		if v.PauseReason != "paused_by_proxy" || v.ReconnectGeneration != round || v.ReconnectAttempt != attempt {
			return
		}
		v.ReconnectNextAt = next
		v.ReconnectExhausted = exhausted
		v.ReconnectLastError = err
	})
	log.Printf("[proxy] reconnect attempt %d/%d failed: %s", attempt, maxAttempts, err)
	return false
}

// clearProxyReconnectState removes the proxy pause and the reconnect state of
// a task that ended.
func clearProxyReconnectState(t *Task) {
	t.updateLifecycle(func(v *taskLifecycleState) {
		if v.PauseReason == "paused_by_proxy" {
			v.PauseReason = ""
		}
		v.ReconnectAttempt, v.ReconnectMax, v.ReconnectNextAt = 0, 0, 0
		v.ReconnectExhausted, v.ReconnectLastError = false, ""
	})
}

// claimProxyReconnectAttempt records the given try number for a task, if the
// state of the task did not change since snapshot st. It returns false when
// another change came first.
func claimProxyReconnectAttempt(t *Task, st taskLifecycleState, attempt, maxAttempts int) bool {
	claimed := false
	t.updateLifecycle(func(v *taskLifecycleState) {
		if v.PauseReason != "paused_by_proxy" || v.ReconnectGeneration != st.ReconnectGeneration || v.ReconnectAttempt != st.ReconnectAttempt {
			return
		}
		v.ReconnectAttempt = attempt
		v.ReconnectMax = maxAttempts
		v.ReconnectNextAt = 0
		claimed = true
	})
	return claimed
}

func (s *Server) proxyReconnectSuccess(ctx context.Context) {
	s.proxyReconnectSuccessWithGuards(ctx, s.snapshotProxyReconnectGuards(false), nil)
}

// proxyReconnectSuccessWithHook is small and private, so tests can put a
// second pause at a known point: right after the admit step releases concMu.
// The product code uses proxyReconnectSuccess without a hook.
func (s *Server) proxyReconnectSuccessWithHook(ctx context.Context, afterAdmission func()) { // semscope: allow(NASA-P10-09) the test hook must run right after the admit step releases concMu
	s.proxyReconnectSuccessWithGuards(ctx, s.snapshotProxyReconnectGuards(false), afterAdmission)
}

func (s *Server) proxyReconnectSuccessWithGuards(ctx context.Context, guards map[string]proxyReconnectGuard, afterAdmission func()) { // semscope: allow(NASA-P10-09) the test hook must run right after the admit step releases concMu
	maxAttempts, interval := s.proxyReconnectConfig()
	s.scheduleMu.Lock()
	defer s.scheduleMu.Unlock()
	for _, t := range s.m.List() {
		guard, ok := guards[t.ID]
		if !ok {
			continue
		}
		if !proxyReconnectGuardMatches(t.lifecycleSnapshot(), guard) {
			continue
		}
		if !s.proxyResumeAllowedBySchedule(ctx, t) {
			continue
		}
		s.resumeProxyTask(ctx, t, guard, afterAdmission, maxAttempts, interval)
	}
}

// proxyResumeAllowedBySchedule tells if the schedule of a task permits a
// resume now. Outside the schedule, it turns the proxy pause into a schedule
// pause. The caller holds scheduleMu.
func (s *Server) proxyResumeAllowedBySchedule(ctx context.Context, t *Task) bool {
	if s.m.pg == nil {
		return true
	}
	inside, scheduleErr := s.proxyResumeInsideSchedule(ctx, t.ID, time.Now())
	if scheduleErr != nil {
		log.Printf("[proxy] schedule gate for task %s: %v", t.ID, scheduleErr)
		return false
	}
	if !inside {
		if err := s.m.ConvertProxyPauseToSchedule(ctx, t.ID); err != nil {
			log.Printf("[proxy] schedule pause task %s: %v", t.ID, err)
		}
		return false
	}
	return true
}

// resumeProxyTask admits a task that waited for the proxy and clears its
// reconnect state. The caller holds scheduleMu.
func (s *Server) resumeProxyTask(ctx context.Context, t *Task, guard proxyReconnectGuard, afterAdmission func(), maxAttempts int, interval time.Duration) { // semscope: allow(NASA-P10-09) the test hook must run right after the admit step releases concMu
	var err error
	if s.engine != nil {
		_, err = s.admitTaskWhenScheduledWithGenerationChecked(ctx, t, "resume", true, false, "paused_by_proxy", true, guard.generation, true)
		if afterAdmission != nil {
			afterAdmission()
		}
	} else {
		err = s.m.ClearPauseReason(ctx, t.ID)
	}
	if err != nil {
		// The admit step checks the saved reason again under concMu. So a
		// user pause, an end of the task, a delete, or an archive cannot
		// revive the task. Keep the probes only if the proxy pause is still valid.
		st := t.lifecycleSnapshot()
		if proxyReconnectGuardMatches(st, guard) && !isTerminalStatus(st.Status) {
			t.updateLifecycle(func(v *taskLifecycleState) {
				v.ReconnectMax = maxAttempts
				v.ReconnectNextAt = time.Now().Add(interval).Unix()
			})
		}
		log.Printf("[proxy] resume task %s: %v", t.ID, err)
		return
	}
	// startAdmittedTask on the path without a queue already resumes the
	// Engine while it holds concMu. Do not call Resume again after the lock
	// release. In the meantime, a parallel pause of a user or the
	// orchestrator can have set a newer barrier.
	t.updateLifecycle(func(v *taskLifecycleState) {
		if !proxyReconnectGuardMatches(*v, guard) {
			return
		}
		v.ReconnectAttempt = 0
		v.ReconnectMax = 0
		v.ReconnectNextAt = 0
		v.ReconnectExhausted = false
		v.ReconnectLastError = ""
	})
}

func (s *Server) testTaskProxy(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	t, ok := s.m.Task(id)
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	proxy := strings.TrimSpace(s.m.GlobalProxy())
	guards := s.snapshotProxyReconnectGuardsWithExhausted(false, true)
	if proxy == "" {
		writeJSON(w, 200, map[string]any{"ok": true, "direct": true})
		s.proxyReconnectSuccessWithGuards(context.WithoutCancel(r.Context()), guards, nil)
		return
	}
	res := s.runProxyProbe(r.Context(), proxy, "", s.m.egressProbes(), 10*time.Second)
	if res.OK {
		s.proxyReconnectSuccessWithGuards(context.WithoutCancel(r.Context()), guards, nil)
	}
	if !res.OK && res.Error == "" {
		res.Error = "proxy probe failed"
	}
	writeJSON(w, 200, map[string]any{"ok": res.OK, "error": res.Error, "task_id": t.ID})
}

func (s *Server) setProxyReconnectSettings(maxAttempts, interval *int) error {
	if maxAttempts != nil {
		if *maxAttempts < 1 || *maxAttempts > 1000 {
			return errors.New("proxy reconnect max must be 1..1000")
		}
		if err := s.m.pg.SetSetting(settingProxyReconnectMax, fmt.Sprint(*maxAttempts)); err != nil {
			return err
		}
	}
	if interval != nil {
		if *interval < 1 || *interval > 86400 {
			return errors.New("proxy reconnect interval must be 1..86400 seconds")
		}
		if err := s.m.pg.SetSetting(settingProxyReconnectInterval, fmt.Sprint(*interval)); err != nil {
			return err
		}
	}
	return nil
}
