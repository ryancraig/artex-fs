package server

// egress_probe.go: connectivity probing for the global egress proxy.
//
// Saving settings.global_proxy only validates the format and sends no traffic at all, so a dead
// proxy saves just fine. This file sends real probe requests: ① the exit IP when connecting
// directly, ② the exit IP through this proxy. egressTarget decides where ② is sent; that is the
// only decision this file has to make.

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"syscall"
	"time"

	"github.com/infrashift/lantern/internal/httpidentity"
	"github.com/infrashift/lantern/traffic"
)

const settingEgressProbeURL = "egress_probe_url"

// defaultEgressProbes are tried in order, stopping at the first success; used when no custom address is set.
var defaultEgressProbes = []string{
	"https://api.ipify.org?format=json", // returns {"ip":"203.0.113.7"}
	"https://ifconfig.me/ip",            // returns plain text 203.0.113.7
}

func (m *Manager) EgressProbeURL() string {
	if m == nil || m.pg == nil {
		return ""
	}
	raw, _, _ := m.pg.GetSetting(settingEgressProbeURL)
	return strings.TrimSpace(raw)
}

// egressProbes reads settings for every probe so saves take effect without a restart.
func (m *Manager) egressProbes() []string {
	if raw := m.EgressProbeURL(); raw != "" {
		return []string{raw}
	}
	return defaultEgressProbes
}

// validateProbeURL only allows absolute http(s) URLs that point at neither the local machine
// nor a link-local address.
//
// The endpoint requires login but still has to be guarded: an agent can be lured by a target
// page into calling it, and inside a container "the local machine" is Lantern itself (the
// management port, cloud metadata at 169.254.169.254). **Private addresses are allowed on
// purpose**: the main use of a custom probe service is an internal echo server, so blocking
// 192.168/10/172.16 would defeat the feature.
func validateProbeURL(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	u, err := url.Parse(raw)
	if err != nil {
		return "", errors.New("probe_url is not a valid URL")
	}
	if !strings.EqualFold(u.Scheme, "http") && !strings.EqualFold(u.Scheme, "https") {
		return "", errors.New("probe_url only supports http / https")
	}
	if u.Host == "" || u.Hostname() == "" {
		return "", errors.New("probe_url is missing a host name")
	}
	if err := probeCheckURL(u); err != nil {
		return "", err
	}
	return raw, nil
}

// probeCheckRedirect validates every hop, blocking bypasses such as a public address that 302s to 127.0.0.1.
func probeCheckRedirect(next *http.Request, via []*http.Request) error {
	if len(via) >= 3 {
		return errors.New("too many redirects")
	}
	if len(via) > 0 && next.URL.Host != via[0].URL.Host {
		return fmt.Errorf("refusing cross-host redirect (%s → %s)", via[0].URL.Host, next.URL.Host)
	}
	return probeCheckURL(next.URL)
}

// probeCheckURL rejects only loopback, link-local, unspecified, and multicast
// destinations. RFC1918 addresses remain valid for intranet echo services.
func probeCheckURL(u *url.URL) error {
	host := strings.TrimSuffix(strings.TrimSpace(u.Hostname()), ".")
	if zone := strings.IndexByte(host, '%'); zone >= 0 {
		host = host[:zone]
	}
	ip := net.ParseIP(host)
	if ip == nil && repeaterLooksNumericHost(host) {
		var ok bool
		ip, ok = repeaterParseLegacyIPv4(host)
		if !ok {
			return fmt.Errorf("refusing unparseable numeric host address %q", host)
		}
	}
	if strings.EqualFold(host, "localhost") || (ip != nil && probeIsBlockedDialIP(ip)) {
		return errors.New("refusing to access local/link-local address")
	}
	return nil
}

func probeIsBlockedDialIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if v4 := ip.To4(); v4 != nil {
		ip = v4
	}
	return ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsInterfaceLocalMulticast() || ip.IsUnspecified() || ip.IsMulticast()
}

// probeBlockSensitiveDial is always enabled for direct probes. Unlike the
// repeater, probe_url has no local-target escape hatch.
func probeBlockSensitiveDial(_, address string, _ syscall.RawConn) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return err
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return fmt.Errorf("cannot parse target address %q", host)
	}
	if probeIsBlockedDialIP(ip) {
		return fmt.Errorf("refusing to access local/link-local address %s", ip)
	}
	return nil
}

// userinfoRe matches user:pass@ in a URL.
var userinfoRe = regexp.MustCompile(`://[^/@\s]+@`)

// maskSecrets strips the username and password from URLs. They would otherwise end up in
// Configured / Path / probes[].error, all three of which are rendered in the UI or logged.
func maskSecrets(s string) string { return userinfoRe.ReplaceAllString(s, "://***@") }

// egressAttempt keeps the failure reason per address, so "cannot reach the proxy" can be told apart from "proxy reachable but no way out".
type egressAttempt struct {
	URL       string `json:"url"`
	OK        bool   `json:"ok"`
	IP        string `json:"ip,omitempty"`
	LatencyMS int64  `json:"latency_ms"`
	Error     string `json:"error,omitempty"`
}

// egressProbeResult is the probe summary for one connection path.
type egressProbeResult struct {
	OK        bool            `json:"ok"`
	ExitIP    string          `json:"exit_ip,omitempty"` // exit IP as seen from outside
	Via       string          `json:"via,omitempty"`     // direct / http / https / socks5
	ViaLabel  string          `json:"via_label,omitempty"`
	LatencyMS int64           `json:"latency_ms"`
	Error     string          `json:"error,omitempty"`
	Probes    []egressAttempt `json:"probes"` // per-address details, for troubleshooting
}

// egressCheck is one row of the report, for one connection path.
type egressCheck struct {
	Key        string            `json:"key"`   // direct | global
	Label      string            `json:"label"` // human-readable description, shown by the frontend as is
	Path       string            `json:"path"`  // proxy address actually used (empty = direct)
	Skipped    bool              `json:"skipped,omitempty"`
	SkipReason string            `json:"skip_reason,omitempty"`
	SkipCode   string            `json:"skip_code,omitempty"`
	Result     egressProbeResult `json:"result"`
}

// egressReport is the response body of POST /api/settings/proxy/test.
type egressReport struct {
	OK             bool             `json:"ok"`          // decided by "② through the global proxy"; falls back to "① direct" when no proxy is configured
	Capture        bool             `json:"capture"`     // whether traffic capture is currently on
	Configured     string           `json:"configured"`  // global_proxy as submitted by the form
	AgentProxy     string           `json:"agent_proxy"` // the actual value returned by ProxyAddr()
	Checks         []egressCheck    `json:"checks"`
	Warnings       []string         `json:"warnings,omitempty"`
	WarningDetails []productMessage `json:"warning_details,omitempty"`
}

// probeEgress touches neither the database nor the Server, so tests can call it directly and fully offline.
func probeEgress(ctx context.Context, proxyRaw, caPEMPath string, probes []string, timeout time.Duration) egressProbeResult {
	start := time.Now()

	// Reuse the traffic package's validation so "what counts as a valid proxy" is defined in exactly one place.
	var proxyURL *url.URL
	if strings.TrimSpace(proxyRaw) != "" {
		u, err := traffic.ValidateProxyURL(proxyRaw)
		if err != nil {
			return egressProbeResult{
				OK:        false,
				Error:     maskSecrets(err.Error()),
				LatencyMS: time.Since(start).Milliseconds(),
				// An empty slice, not nil: nil serializes to JSON null and breaks the frontend, which treats it as an array.
				Probes: []egressAttempt{},
			}
		}
		proxyURL = u
	}

	tr, caErr := buildProbeTransport(proxyURL, caPEMPath)

	client := &http.Client{
		Transport: tr,
		// 2 seconds longer than ctx, so ctx expires first and the error reads "context deadline exceeded".
		Timeout:       timeout + 2*time.Second,
		CheckRedirect: probeCheckRedirect,
	}

	attempts := make([]egressAttempt, 0, len(probes))
	for _, target := range probes {
		reqCtx, cancel := context.WithTimeout(ctx, timeout)
		t0 := time.Now()
		ip, err := probeOne(reqCtx, client, target)
		cancel()

		a := egressAttempt{URL: maskSecrets(target), LatencyMS: time.Since(t0).Milliseconds()}
		if err != nil {
			a.Error = maskSecrets(err.Error())
			// Only add the note on certificate errors; otherwise an unreachable proxy would also carry an unrelated CA remark.
			// It has to go into probes[].error: that is what the UI renders, not result.error.
			if caErr != nil && strings.Contains(a.Error, "certificate") {
				a.Error = "the traffic-capture CA is unavailable (" + caErr.Error() + "): the certificate error may come from that. " + a.Error
			}
		} else {
			a.OK, a.IP = true, ip
		}
		attempts = append(attempts, a)

		if a.OK {
			// via describes the proxy protocol, not the network type of the exit.
			via, viaLabel := "direct", "Direct"
			if proxyURL != nil {
				via, viaLabel = proxyURL.Scheme, schemeLabel(proxyURL.Scheme)
			}
			return egressProbeResult{
				OK:        true,
				ExitIP:    ip,
				Via:       via,
				ViaLabel:  viaLabel,
				LatencyMS: time.Since(start).Milliseconds(),
				Probes:    attempts,
			}
		}
	}

	return egressProbeResult{
		OK:        false,
		Error:     "all probe addresses failed",
		LatencyMS: time.Since(start).Milliseconds(),
		Probes:    attempts,
	}
}

// schemeLabel turns a scheme name into a readable label ("http" → "HTTP proxy").
func schemeLabel(scheme string) string {
	switch strings.ToLower(scheme) {
	case "http":
		return "HTTP proxy"
	case "https":
		return "HTTPS proxy"
	case "socks5", "socks5h":
		return "SOCKS5 proxy"
	default:
		return strings.ToUpper(scheme) + " proxy"
	}
}

// buildProbeTransport cannot use http.DefaultTransport: its Proxy reads HTTP_PROXY from the
// container, so the "direct" test would actually go through a proxy. Leaving Proxy nil here is
// what makes it truly direct.
func buildProbeTransport(proxyURL *url.URL, caPEMPath string) (*http.Transport, error) {
	tr := &http.Transport{
		DisableKeepAlives:   true,
		TLSHandshakeTimeout: 8 * time.Second,
	}
	if proxyURL != nil {
		tr.Proxy = http.ProxyURL(proxyURL)
	} else {
		// For direct probes, check again at dial time: this blocks names that only resolve to 127.0.0.1 afterwards (DNS rebinding).
		// Not installed when going through a proxy: the dial target is then the proxy address, and a local proxy on 127.0.0.1 is allowed.
		tr.DialContext = (&net.Dialer{Timeout: 10 * time.Second, Control: probeBlockSensitiveDial}).DialContext
	}
	// Do not panic when the CA is unavailable; return the reason so it is added to the failure message. Otherwise only an x509 error shows and the real cause stays hidden.
	if path := strings.TrimSpace(caPEMPath); path != "" {
		pemBytes, err := os.ReadFile(path)
		if err != nil {
			return tr, fmt.Errorf("cannot read %s", path)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pemBytes) {
			return tr, fmt.Errorf("%s is not valid PEM", path)
		}
		tr.TLSClientConfig = &tls.Config{RootCAs: pool}
	}
	return tr, nil
}

// probeOne supports JSON ({"ip":"..."}) and plain text; anything it cannot recognize is an error, never a guessed IP.
func probeOne(ctx context.Context, client *http.Client, target string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return "", err
	}
	httpidentity.Apply(req)

	resp, err := client.Do(req)
	if err != nil {
		// Return as is: dial refused / deadline exceeded / x509 each point to a different fault.
		return "", err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<10))
	if err != nil {
		return "", err
	}
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("HTTP %d", resp.StatusCode)
	}

	var v struct {
		IP string `json:"ip"`
	}
	if json.Unmarshal(body, &v) == nil && v.IP != "" {
		if net.ParseIP(strings.TrimSpace(v.IP)) == nil {
			return "", errors.New("the ip field in the response is not a valid IP")
		}
		return strings.TrimSpace(v.IP), nil
	}

	// net.ParseIP also rejects HTML (anti-bot pages, proxy error pages).
	if s := strings.TrimSpace(string(body)); net.ParseIP(s) != nil {
		return s, nil
	}
	return "", fmt.Errorf("could not parse an IP from the response (received %d bytes; possibly an anti-bot page or a proxy error page)", len(body))
}

// egressTarget decides where ② sends its request:
//
//	capture off → form value; capture on + saved → MITM; capture on + unsaved → form value (skips MITM)
//
// The third case cannot go through MITM: the MITM upstream is only updated by SetGlobalProxy and
// never sees the new value in the request body, so it would only test the old proxy. viaMITM lets
// the caller relax the timeout.
func egressTarget(cfg string, capture, pending bool, agentProxy, agentCA string) (addr, ca string, viaMITM bool) {
	if cfg == "" {
		return "", "", false
	}
	if capture && !pending && agentProxy != "" {
		return agentProxy, agentCA, true
	}
	return cfg, "", false
}

// testEgressProxy mirrors testWebSearch: the address comes from the request body (so unsaved
// values can be tested), empty means test the direct connection, and it always returns 200 with
// the outcome in ok.
func (s *Server) testEgressProxy(w http.ResponseWriter, r *http.Request) {
	var req struct {
		GlobalProxy string  `json:"global_proxy"`
		ProbeURL    *string `json:"probe_url"` // omitted = saved address; empty string = default; non-empty = temporary override
		Resume      bool    `json:"resume"`    // manual settings probe may release paused_by_proxy tasks
	}
	// The body holds a single address; cap it so nobody can stuff in a large payload.
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	// An empty body is the same as testing the direct connection.
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
		writeErr(w, 400, err.Error())
		return
	}

	probes := s.m.egressProbes()
	if req.ProbeURL != nil {
		probes = defaultEgressProbes
		if u := strings.TrimSpace(*req.ProbeURL); u != "" {
			checked, err := validateProbeURL(u)
			if err != nil {
				writeErr(w, 400, err.Error())
				return
			}
			probes = []string{checked}
		}
	}

	// These calls decide which path the agent will actually take.
	capture := s.m.TrafficEnabled() // traffic capture switch
	agentProxy := s.m.ProxyAddr()   // proxy address the agent actually uses
	agentCA := s.m.ProxyCACert()    // path of the MITM CA when capture is on; empty when off
	savedProxy := s.m.GlobalProxy() // the saved global_proxy

	// Overall cap of 40s: the per-request Timeout bounds one attempt, not the total, and the frontend fetch has no timeout.
	ctx, cancel := context.WithTimeout(r.Context(), 40*time.Second)
	defer cancel()
	var proxyGuards map[string]proxyReconnectGuard
	if req.Resume {
		proxyGuards = s.snapshotProxyReconnectGuardsWithExhausted(false, true)
	}

	configuredProxy := strings.TrimSpace(req.GlobalProxy)
	if strings.Contains(configuredProxy, "***") || strings.Contains(configuredProxy, "******") {
		configuredProxy = s.m.GlobalProxy()
	}
	// When the form value differs from the saved one, ② still tests the form value while the agent uses the saved one, so a warning is required.
	// Normalize before comparing: a trailing slash does not count as "unsaved".
	pending := normalizeProxy(configuredProxy) != normalizeProxy(savedProxy)
	rep := egressReport{
		Capture:    capture,
		Configured: maskSecrets(configuredProxy),
		AgentProxy: maskSecrets(agentProxy),
	}

	rep.Checks = append(rep.Checks, egressCheck{
		Key:    "direct",
		Label:  "① Direct outbound IP",
		Result: s.runProxyProbe(ctx, "", "", probes, 10*time.Second),
	})

	if configuredProxy != "" {
		probeAddr, probeCA, viaMITM := egressTarget(configuredProxy, capture, pending, agentProxy, agentCA)
		timeout := 10 * time.Second
		if viaMITM {
			timeout = 15 * time.Second // one extra hop of TLS decryption and re-signing
		}
		rep.Checks = append(rep.Checks, egressCheck{
			Key:   "global",
			Label: "② Global proxy outbound IP",
			// Path is the address actually probed (8788 when going through MITM); look at this when troubleshooting.
			Path:   maskSecrets(probeAddr),
			Result: s.runProxyProbe(ctx, probeAddr, probeCA, probes, timeout),
		})
	} else {
		skipReason := "The field is empty; no proxy is configured"
		skipCode := "no_proxy"
		if savedProxy != "" {
			// Saying "no proxy is configured" would contradict W1 ("Agents still use xxx").
			skipReason = "The field is empty; the saved proxy is still active"
			skipCode = "saved_proxy_active"
		}
		rep.Checks = append(rep.Checks, egressCheck{
			Key:        "global",
			Label:      "② Global proxy outbound IP",
			Skipped:    true,
			SkipReason: skipReason,
			SkipCode:   skipCode,
			Result:     egressProbeResult{Probes: []egressAttempt{}},
		})
	}

	rep.OK = judgeEgress(rep)
	rep.Warnings = egressWarnings(rep, pending, savedProxy)
	rep.WarningDetails = egressWarningDetails(rep, pending, savedProxy)
	if req.Resume && rep.OK && !pending {
		// The navbar uses the same probe endpoint for display-only polling but
		// omits resume. Only an explicit settings-page test can release the
		// guarded paused_by_proxy tasks.
		s.proxyReconnectSuccessWithGuards(proxyGuards, nil)
	}
	writeJSON(w, 200, rep)
}

// normalizeProxy only canonicalizes the spelling and does not validate; empty strings and parse failures are returned unchanged.
func normalizeProxy(raw string) string {
	return strings.TrimRight(strings.TrimSpace(raw), "/")
}

// judgeEgress goes by ②; only when ② is skipped does it look at ①. It must not treat "any row succeeded" as success.
func judgeEgress(rep egressReport) bool {
	for _, c := range rep.Checks {
		if c.Key == "global" && !c.Skipped {
			return c.Result.OK
		}
	}
	for _, c := range rep.Checks {
		if c.Key == "direct" {
			return c.Result.OK
		}
	}
	return false
}

// egressWarnings produces the reminders that are easy to miss when only looking at the numbers.
func egressWarnings(rep egressReport, pending bool, savedProxy string) []string {
	var out []string
	for _, notice := range egressWarningDetails(rep, pending, savedProxy) {
		out = append(out, notice.Message)
	}
	return out
}

func egressWarningDetails(rep egressReport, pending bool, savedProxy string) []productMessage {
	var out []productMessage
	add := func(code string, params map[string]any, message string) {
		out = append(out, productMessage{Code: code, Params: params, Message: message})
	}
	safeSavedProxy := maskSecrets(savedProxy)

	// W1: the agent uses the saved configuration; without saying so, "the test passed" would be read as "it is configured".
	if pending {
		switch {
		case rep.Configured == "":
			add("pending_direct", map[string]any{"proxy": safeSavedProxy}, "This change is not saved. Agents still use "+safeSavedProxy+". Saving will switch to a direct connection.")
		case savedProxy == "":
			add("pending_proxy", nil, "This address is not saved. Agents still connect directly. "+
				"The test uses the value in the field; save it to apply.")
		default:
			add("pending_change", map[string]any{"proxy": safeSavedProxy}, "This address is not saved. Agents still use "+safeSavedProxy+
				". The test uses the value in the field; save it to apply.")
		}
	}

	var directIP, proxyIP string
	proxyOK := false
	for _, c := range rep.Checks {
		switch c.Key {
		case "direct":
			directIP = c.Result.ExitIP
		case "global":
			if !c.Skipped {
				proxyIP = c.Result.ExitIP
				proxyOK = c.Result.OK
			}
		}
	}

	// W2 looks at the saved value and only fires when ② passed: if it did not, "passing here does not mean" has no basis.
	if !rep.Capture && proxyOK && strings.HasPrefix(strings.ToLower(savedProxy), "socks5") {
		add("socks_without_capture", nil, "Traffic capture is disabled with SOCKS5. This test uses a Go client that always respects the proxy, "+
			"but the agent's tools may not: curl works, while python urllib fails outright. "+
			"A successful test here does not mean every tool works; enable traffic capture for a reliable setup (the MITM proxy then dials itself).")
	}

	// W3: both rows match → the proxy may not be in effect, or the peer just forwards transparently.
	if directIP != "" && proxyIP != "" && directIP == proxyIP {
		add("same_ip", map[string]any{"ip": directIP}, fmt.Sprintf("Direct and proxy connections have the same outbound IP (%s). The proxy may be inactive or forwarding transparently, "+
			"or the jump host may sit behind the same NAT as this machine (so the exit is the same anyway). "+
			"To tell them apart, set an internal echo service as the custom IP probe service and check whether the source IP it sees is the jump host.", directIP))
	}

	// W4 also looks at the saved value; otherwise it would contradict W1.
	if rep.Capture && savedProxy == "" {
		add("capture_direct", nil, "Traffic capture is enabled, but no global proxy is configured. Capture only records traffic; outbound connections are still direct.")
	}

	// W5: inside a container 127.0.0.1 is the container itself and cannot reach a proxy on the host.
	if isLoopbackProxy(rep.Configured) {
		add("loopback_proxy", nil, "The proxy uses a loopback address (127.0.0.1 / localhost). "+
			"If Lantern runs in a container, 127.0.0.1 refers to the container itself and cannot reach a proxy on the host; "+
			"use a reachable host IP instead (such as http://192.168.x.x:port).")
	}

	return out
}

func isLoopbackProxy(raw string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Hostname() == "" {
		return false
	}
	h := strings.ToLower(u.Hostname())
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}
