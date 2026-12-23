package server

// egress_probe.go: connection probes for the global egress proxy.
//
// A save of settings.global_proxy checks only the format and sends no traffic, so
// a dead proxy saves without an error. This file sends real probe requests: ① the
// exit IP of a direct connection, ② the exit IP through this proxy. egressTarget
// selects the address of ②. That is the only choice that this file makes.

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
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"

	"log"

	"github.com/infrashift/lantern/internal/httpidentity"
	"github.com/infrashift/lantern/traffic"
)

const settingEgressProbeURL = "egress_probe_url"

// defaultEgressProbes gives the probe addresses for a manager without a custom
// address. The probe tries them in order and stops at the first success.
func defaultEgressProbes() []string {
	return []string{
		"https://api.ipify.org?format=json", // returns {"ip":"203.0.113.7"}
		"https://ifconfig.me/ip",            // returns plain text 203.0.113.7
	}
}

// EgressProbeURL gives the saved custom probe address, or "" if there is none.
func (m *Manager) EgressProbeURL() string {
	if m == nil || m.pg == nil {
		return ""
	}
	raw, _, err := m.pg.GetSetting(settingEgressProbeURL)
	if err != nil {
		log.Printf("[egress] read the probe url setting: %v", err)
	}
	return strings.TrimSpace(raw)
}

// egressProbes reads the settings for each probe, so a save has an effect
// without a restart.
func (m *Manager) egressProbes() []string {
	if raw := m.EgressProbeURL(); raw != "" {
		return []string{raw}
	}
	return defaultEgressProbes()
}

// validateProbeURL accepts only absolute http(s) URLs that do not point at the
// local machine or at a link-local address.
//
// The endpoint needs a login, but it needs a guard too. A target page can trick
// an agent into a call to it. In a container, "the local machine" is Lantern
// itself: the admin port and the cloud metadata at 169.254.169.254. **The
// function accepts private addresses on purpose.** The main use of a custom
// probe service is an internal echo server, so a block of 192.168/10/172.16
// stops the feature.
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

// probeCheckRedirect checks each hop. It stops a bypass, such as a public
// address that sends a 302 to 127.0.0.1.
func probeCheckRedirect(next *http.Request, via []*http.Request) error {
	if len(via) >= 3 {
		return errors.New("too many redirects")
	}
	if len(via) > 0 && next.URL.Host != via[0].URL.Host {
		return fmt.Errorf("refusing cross-host redirect (%s → %s)", via[0].URL.Host, next.URL.Host)
	}
	return probeCheckURL(next.URL)
}

// probeCheckURL refuses only loopback, link-local, unspecified, and multicast
// destinations. RFC1918 addresses stay valid for intranet echo services.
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

// probeBlockSensitiveDial is always on for direct probes. The repeater has an
// option for local targets, but probe_url does not.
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
var userinfoRe = regexp.MustCompile(`://[^/@\s]+@`) // semscope: allow(NASA-P10-06) compiled regexp constant

// maskSecrets removes the user name and the password from URLs. Else they go
// into Configured, Path, and probes[].error. The UI shows all three, and the
// log can show them too.
func maskSecrets(s string) string { return userinfoRe.ReplaceAllString(s, "://***@") }

// egressAttempt keeps the failure reason of each address. So the UI can show
// the difference between "cannot reach the proxy" and "the proxy answers but
// has no way out".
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
	Probes    []egressAttempt `json:"probes"` // details of each address, to help find a fault
}

// egressCheck is one row of the report, for one connection path.
type egressCheck struct {
	Key        string            `json:"key"`   // direct | global
	Label      string            `json:"label"` // text for people; the frontend shows it without a change
	Path       string            `json:"path"`  // proxy address that the probe used (empty = direct)
	Skipped    bool              `json:"skipped,omitempty"`
	SkipReason string            `json:"skip_reason,omitempty"`
	SkipCode   string            `json:"skip_code,omitempty"`
	Result     egressProbeResult `json:"result"`
}

// egressReport is the response body of POST /api/settings/proxy/test.
type egressReport struct {
	OK             bool             `json:"ok"`          // result of "② through the global proxy"; "① direct" without a proxy
	Capture        bool             `json:"capture"`     // true when traffic capture is on
	Configured     string           `json:"configured"`  // global_proxy from the form
	AgentProxy     string           `json:"agent_proxy"` // the value that ProxyAddr() gives
	Checks         []egressCheck    `json:"checks"`
	Warnings       []string         `json:"warnings,omitempty"`
	WarningDetails []productMessage `json:"warning_details,omitempty"`
}

// probeEgress does not use the database or the Server, so tests can call it
// directly and without a network.
func probeEgress(ctx context.Context, proxyRaw, caPEMPath string, probes []string, timeout time.Duration) egressProbeResult {
	start := time.Now()

	// The traffic package checks the proxy, so only one place defines a valid
	// proxy.
	var proxyURL *url.URL
	if strings.TrimSpace(proxyRaw) != "" {
		u, err := traffic.ValidateProxyURL(proxyRaw)
		if err != nil {
			return egressProbeResult{
				OK:        false,
				Error:     maskSecrets(err.Error()),
				LatencyMS: time.Since(start).Milliseconds(),
				// An empty slice, not nil: nil becomes JSON null, and the
				// frontend expects an array.
				Probes: []egressAttempt{},
			}
		}
		proxyURL = u
	}

	tr, caErr := buildProbeTransport(proxyURL, caPEMPath)

	client := &http.Client{
		Transport: tr,
		// 2 seconds more than ctx, so ctx stops first and the error is
		// "context deadline exceeded".
		Timeout:       timeout + 2*time.Second,
		CheckRedirect: probeCheckRedirect,
	}

	attempts := make([]egressAttempt, 0, len(probes))
	for _, target := range probes {
		a := probeAttempt(ctx, client, target, timeout, caErr)
		attempts = append(attempts, a)
		if a.OK {
			// via gives the proxy protocol, not the network type of the exit.
			via, viaLabel := "direct", "Direct"
			if proxyURL != nil {
				via, viaLabel = proxyURL.Scheme, schemeLabel(proxyURL.Scheme)
			}
			return egressProbeResult{
				OK:        true,
				ExitIP:    a.IP,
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

// probeAttempt sends one probe to target and gives its result.
func probeAttempt(ctx context.Context, client *http.Client, target string, timeout time.Duration, caErr error) egressAttempt {
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	t0 := time.Now()
	ip, err := probeOne(reqCtx, client, target)
	cancel()

	a := egressAttempt{URL: maskSecrets(target), LatencyMS: time.Since(t0).Milliseconds()}
	if err != nil {
		a.Error = maskSecrets(err.Error())
		// Add the note only on certificate errors. Else an unreachable proxy
		// also gets a CA note that has no relation to the fault. The note must
		// go into probes[].error, because the UI shows that and not
		// result.error.
		if caErr != nil && strings.Contains(a.Error, "certificate") {
			a.Error = "the traffic-capture CA is unavailable (" + caErr.Error() + "): the certificate error may come from that. " + a.Error
		}
		return a
	}
	a.OK, a.IP = true, ip
	return a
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

// buildProbeTransport cannot use http.DefaultTransport. Its Proxy reads
// HTTP_PROXY from the container, so the "direct" test then goes through a
// proxy. A nil Proxy here makes the test direct.
func buildProbeTransport(proxyURL *url.URL, caPEMPath string) (*http.Transport, error) {
	tr := &http.Transport{
		DisableKeepAlives:   true,
		TLSHandshakeTimeout: 8 * time.Second,
	}
	if proxyURL != nil {
		tr.Proxy = http.ProxyURL(proxyURL)
	} else {
		// For direct probes, check again when the dialer connects. This stops
		// names that later resolve to 127.0.0.1 (a DNS rebind attack). A probe
		// through a proxy does not get this check. Its dial target is the proxy
		// address, and the user can use a local proxy on 127.0.0.1.
		tr.DialContext = (&net.Dialer{Timeout: 10 * time.Second, Control: probeBlockSensitiveDial}).DialContext
	}
	// Do not panic when the CA is unavailable. Return the reason, so that the
	// caller adds it to the failure message. Else only an x509 error shows, and
	// the real cause stays hidden.
	if path := strings.TrimSpace(caPEMPath); path != "" {
		pemBytes, err := os.ReadFile(filepath.Clean(path))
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

// probeOne reads JSON ({"ip":"..."}) and plain text. Other answers are an
// error and never a guessed IP.
func probeOne(ctx context.Context, client *http.Client, target string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, http.NoBody)
	if err != nil {
		return "", err
	}
	httpidentity.Apply(req)

	resp, err := client.Do(req)
	if err != nil {
		// Return the error without a change: a refused dial, a deadline, and
		// an x509 error each point to a different fault.
		return "", err
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<10))
	if closeErr := resp.Body.Close(); closeErr != nil {
		log.Printf("[egress] close probe response body: %v", closeErr)
	}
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

	// net.ParseIP also refuses HTML (anti-bot pages, proxy error pages).
	if s := strings.TrimSpace(string(body)); net.ParseIP(s) != nil {
		return s, nil
	}
	return "", fmt.Errorf("could not parse an IP from the response (received %d bytes; possibly an anti-bot page or a proxy error page)", len(body))
}

// egressTarget selects the address of the ② request:
//
//	capture off → form value; capture on + saved → MITM; capture on + unsaved → form value (skips MITM)
//
// The third case cannot go through MITM. Only SetGlobalProxy changes the MITM
// upstream, so the MITM does not see the new value in the request body. A test
// through the MITM then tests only the old proxy. With viaMITM, the caller
// can give a longer timeout.
func egressTarget(cfg string, capture, pending bool, agentProxy, agentCA string) (addr, ca string, viaMITM bool) {
	if cfg == "" {
		return "", "", false
	}
	if capture && !pending && agentProxy != "" {
		return agentProxy, agentCA, true
	}
	return cfg, "", false
}

// egressTestRequest is the body of POST /api/settings/proxy/test.
type egressTestRequest struct {
	GlobalProxy string  `json:"global_proxy"`
	ProbeURL    *string `json:"probe_url"` // omitted = saved address; empty string = default; not empty = override for this test
	Resume      bool    `json:"resume"`    // a manual probe on the settings page can release paused_by_proxy tasks
}

// egressPaths holds the values that select the path of the agent traffic.
type egressPaths struct {
	capture    bool   // the traffic capture switch
	agentProxy string // the proxy address that the agent uses
	agentCA    string // the path of the MITM CA when capture is on; empty when off
	savedProxy string // the saved global_proxy
}

// testEgressProxy works like testWebSearch. The address comes from the
// request body, so a test can use values that are not saved. An empty
// address tests the direct connection. The answer is always 200, and ok
// holds the result.
func (s *Server) testEgressProxy(w http.ResponseWriter, r *http.Request) {
	var req egressTestRequest
	// The body holds one address. The cap stops a large payload. An empty
	// body tests the direct connection.
	if err := decodeOptionalBody(w, r, 64<<10, "#TestEgressProxyRequest", &req); err != nil {
		writeErr(w, bodyErrorStatus(err), err.Error())
		return
	}
	probes, ok := s.egressTestProbes(w, req.ProbeURL)
	if !ok {
		return
	}

	// These calls give the path that the agent uses.
	paths := egressPaths{
		capture:    s.m.TrafficEnabled(),
		agentProxy: s.m.ProxyAddr(),
		agentCA:    s.m.ProxyCACert(),
		savedProxy: s.m.GlobalProxy(),
	}

	// The cap of the full test is 40s. The Timeout of a request limits one try
	// and not the total, and the fetch of the frontend has no timeout.
	ctx, cancel := context.WithTimeout(r.Context(), 40*time.Second)
	defer cancel()
	var proxyGuards map[string]proxyReconnectGuard
	if req.Resume {
		proxyGuards = s.snapshotProxyReconnectGuardsWithExhausted(false, true)
	}

	configuredProxy := s.formProxy(req.GlobalProxy)
	// When the form value is not the saved value, ② tests the form value.
	// But the agent uses the saved value, so the report needs a warning. Both
	// values get a clean form first, so a slash at the end does not count as
	// "not saved".
	pending := normalizeProxy(configuredProxy) != normalizeProxy(paths.savedProxy)
	rep := egressReport{
		Capture:    paths.capture,
		Configured: maskSecrets(configuredProxy),
		AgentProxy: maskSecrets(paths.agentProxy),
	}

	// Go runs the arguments from left to right, so the direct probe runs first.
	rep.Checks = append(rep.Checks, egressCheck{
		Key:    "direct",
		Label:  "① Direct outbound IP",
		Result: s.runProxyProbe(ctx, "", "", probes, 10*time.Second),
	}, s.globalEgressCheck(ctx, configuredProxy, pending, paths, probes))

	rep.OK = judgeEgress(rep)
	rep.Warnings = egressWarnings(rep, pending, paths.savedProxy)
	rep.WarningDetails = egressWarningDetails(rep, pending, paths.savedProxy)
	if req.Resume && rep.OK && !pending {
		// The navbar polls the same probe endpoint only to show the state, and
		// it omits resume. Only an explicit test on the settings page can
		// release the guarded paused_by_proxy tasks.
		s.proxyReconnectSuccessWithGuards(ctx, proxyGuards, nil)
	}
	writeJSON(w, 200, rep)
}

// formProxy gives the proxy of the form. A masked value from the UI means the
// saved proxy.
func (s *Server) formProxy(raw string) string {
	configuredProxy := strings.TrimSpace(raw)
	if strings.Contains(configuredProxy, "***") || strings.Contains(configuredProxy, "******") {
		return s.m.GlobalProxy()
	}
	return configuredProxy
}

// egressTestProbes gives the probe addresses of a test. It writes 400 and
// returns false when the probe_url of the request is not valid.
func (s *Server) egressTestProbes(w http.ResponseWriter, probeURL *string) ([]string, bool) {
	if probeURL == nil {
		return s.m.egressProbes(), true
	}
	u := strings.TrimSpace(*probeURL)
	if u == "" {
		return defaultEgressProbes(), true
	}
	checked, err := validateProbeURL(u)
	if err != nil {
		writeErr(w, 400, err.Error())
		return nil, false
	}
	return []string{checked}, true
}

// globalEgressCheck gives the ② row of the report. Without a proxy in the
// form, the function marks the row as skipped.
func (s *Server) globalEgressCheck(ctx context.Context, configuredProxy string, pending bool, paths egressPaths, probes []string) egressCheck {
	if configuredProxy != "" {
		probeAddr, probeCA, viaMITM := egressTarget(configuredProxy, paths.capture, pending, paths.agentProxy, paths.agentCA)
		timeout := 10 * time.Second
		if viaMITM {
			timeout = 15 * time.Second // one more hop that decrypts and signs TLS again
		}
		return egressCheck{
			Key:   "global",
			Label: "② Global proxy outbound IP",
			// Path is the address of the probe (8788 through MITM). Look at
			// it to find a fault.
			Path:   maskSecrets(probeAddr),
			Result: s.runProxyProbe(ctx, probeAddr, probeCA, probes, timeout),
		}
	}
	skipReason := "The field is empty; no proxy is configured"
	skipCode := "no_proxy"
	if paths.savedProxy != "" {
		// The skip reason must not contradict W1 ("Agents still use xxx").
		skipReason = "The field is empty; the saved proxy is still active"
		skipCode = "saved_proxy_active"
	}
	return egressCheck{
		Key:        "global",
		Label:      "② Global proxy outbound IP",
		Skipped:    true,
		SkipReason: skipReason,
		SkipCode:   skipCode,
		Result:     egressProbeResult{Probes: []egressAttempt{}},
	}
}

// normalizeProxy gives a clean form of the text only. It does not check the
// value. It gives empty strings and values that do not parse without a
// change.
func normalizeProxy(raw string) string {
	return strings.TrimRight(strings.TrimSpace(raw), "/")
}

// judgeEgress uses the result of ②. It looks at ① only when the report
// skips ②. A success of one row is not a success of the test.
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

// egressWarnings gives the notes that a person can miss when they read
// only the numbers.
func egressWarnings(rep egressReport, pending bool, savedProxy string) []string {
	var out []string
	for _, notice := range egressWarningDetails(rep, pending, savedProxy) {
		out = append(out, notice.Message)
	}
	return out
}

// egressWarningDetails gives the warnings of a report, each with a code and
// parameters for the frontend.
func egressWarningDetails(rep egressReport, pending bool, savedProxy string) []productMessage {
	var out []productMessage
	add := func(code string, params map[string]any, message string) {
		out = append(out, productMessage{Code: code, Params: params, Message: message})
	}
	safeSavedProxy := maskSecrets(savedProxy)

	// W1: the agent uses the saved config. Without this note, a person can
	// think that "the test passed" means "the config is active".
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

	directIP, proxyIP, proxyOK := egressCheckIPs(rep)

	// W2 looks at the saved value, and only when ② passed. If ② failed, the
	// text "a successful test here does not mean" has no basis.
	if !rep.Capture && proxyOK && strings.HasPrefix(strings.ToLower(savedProxy), "socks5") {
		add("socks_without_capture", nil, "Traffic capture is disabled with SOCKS5. This test uses a Go client that always respects the proxy, "+
			"but the agent's tools may not: curl works, while python urllib fails outright. "+
			"A successful test here does not mean every tool works; enable traffic capture for a reliable setup (the MITM proxy then dials itself).")
	}

	// W3: both rows have the same IP. The proxy can be inactive, or the peer
	// only forwards the traffic.
	if directIP != "" && proxyIP != "" && directIP == proxyIP {
		add("same_ip", map[string]any{"ip": directIP}, fmt.Sprintf("Direct and proxy connections have the same outbound IP (%s). The proxy may be inactive or forwarding transparently, "+
			"or the jump host may sit behind the same NAT as this machine (so the exit is the same anyway). "+
			"To tell them apart, set an internal echo service as the custom IP probe service and check whether the source IP it sees is the jump host.", directIP))
	}

	// W4 also looks at the saved value. Else it contradicts W1.
	if rep.Capture && savedProxy == "" {
		add("capture_direct", nil, "Traffic capture is enabled, but no global proxy is configured. Capture only records traffic; outbound connections are still direct.")
	}

	// W5: in a container, 127.0.0.1 is the container itself and cannot reach a
	// proxy on the host.
	if isLoopbackProxy(rep.Configured) {
		add("loopback_proxy", nil, "The proxy uses a loopback address (127.0.0.1 / localhost). "+
			"If Lantern runs in a container, 127.0.0.1 refers to the container itself and cannot reach a proxy on the host; "+
			"use a reachable host IP instead (such as http://192.168.x.x:port).")
	}

	return out
}

// egressCheckIPs gives the exit IP of the direct row. It also gives the exit
// IP and the result of the global row, if the report did not skip it.
func egressCheckIPs(rep egressReport) (directIP, proxyIP string, proxyOK bool) {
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
	return directIP, proxyIP, proxyOK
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
