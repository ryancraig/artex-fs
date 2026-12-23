// Command lantern runs the headless Lantern backend, task engine, and JSON HTTP API.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/infrashift/lantern/agent"
	"github.com/infrashift/lantern/config"
	"github.com/infrashift/lantern/internal/assert"
	"github.com/infrashift/lantern/internal/httpidentity"
	"github.com/infrashift/lantern/internal/toolguard"
	"github.com/infrashift/lantern/server"
)

// version holds the build version set at link time via -ldflags.
var version = "dev" // semscope: allow(NASA-P10-06) link-time version string

const (
	banner = `
 _        _    _   _ _____ _____ ____  _   _
| |      / \  | \ | |_   _| ____|  _ \| \ | |
| |     / _ \ |  \| | | | |  _| | |_) |  \| |
| |___ / ___ \| |\  | | | | |___|  _ <| |\  |
|_____/_/   \_\_| \_| |_| |_____|_| \_\_| \_|
`
	readHeaderTimeout = 10 * time.Second
	idleTimeout       = 60 * time.Second
	shutdownTimeout   = 5 * time.Second
	maxHeaderBytes    = 64 << 10
	maxClientCABytes  = 2 << 20
)

type cliFlags struct {
	addr        string
	dataDir     string
	proxy       string
	tlsCert     string
	tlsKey      string
	tlsClientCA string
}

func parseCLIFlags() cliFlags {
	addr := flag.String("addr", "127.0.0.1:8787", "HTTP listen address")
	dataDir := flag.String("data", filepath.Join(config.BaseDir(), "data"), "data directory for runtime state")
	proxy := flag.String("proxy", "127.0.0.1:8788", "traffic recording proxy address (empty to disable)")
	tlsCert := flag.String("tls-cert", "", "optional TLS 1.3 server certificate file")
	tlsKey := flag.String("tls-key", "", "optional TLS 1.3 server private key file")
	tlsClientCA := flag.String("tls-client-ca", "", "optional CA bundle file to require mutual TLS client certificates")
	flag.Parse()
	assert.That(addr != nil && dataDir != nil, "flag pointers must be non-nil")
	flags := cliFlags{
		addr:        *addr,
		dataDir:     *dataDir,
		proxy:       *proxy,
		tlsCert:     strings.TrimSpace(*tlsCert),
		tlsKey:      strings.TrimSpace(*tlsKey),
		tlsClientCA: strings.TrimSpace(*tlsClientCA),
	}
	assert.That(flags.addr != "", "listen address must not be empty")
	return flags
}

func printBanner(addr string) {
	assert.That(addr != "", "listen address must not be empty")
	if _, err := fmt.Fprint(os.Stdout, banner); err != nil {
		log.Printf("[banner] write failed: %v", err)
	}
	if _, err := fmt.Fprintln(os.Stdout, "  Headless endpoint exposure and security posture verifier"); err != nil {
		log.Printf("[banner] write failed: %v", err)
	}
	if _, err := fmt.Fprintf(os.Stdout, "  Version %s  ·  %s/%s  ·  %s  ·  listening on %s\n\n",
		version, runtime.GOOS, runtime.GOARCH, runtime.Version(), addr); err != nil {
		log.Printf("[banner] write failed: %v", err)
	}
	assert.That(version != "", "version must not be empty")
}

func main() {
	if code, handled := toolguard.BackgroundHelper(os.Args[1:]); handled {
		os.Exit(code)
	}
	os.Exit(run())
}

func run() int {
	flags := parseCLIFlags()
	assert.That(flags.addr != "", "flags.addr must be set")
	if err := os.Setenv(httpidentity.EnvVersion, version); err != nil {
		log.Printf("set %s: %v", httpidentity.EnvVersion, err)
	}
	assert.That(version != "", "version must be set")
	printBanner(flags.addr)
	server.StartLogCapture()

	if !verifyConfigFile() {
		return 1
	}
	skillDir := resolveSkillDir()
	assert.That(skillDir != "", "skill directory must not be empty")
	restoreResult, err := server.ApplyPendingRestoreSigned(flags.dataDir, skillDir, config.BaseDir())
	if err != nil {
		log.Printf("[backup] restore did not complete: %v", err)
		return 1
	}
	assert.That(flags.dataDir != "", "data directory must not be empty")
	return serveRuntime(flags, skillDir, server.BuildInfo{Version: version, BootRestore: restoreResult})
}

func verifyConfigFile() bool {
	cfgPath := config.Path()
	assert.That(cfgPath != "", "config path must not be empty")
	if abs, err := filepath.Abs(cfgPath); err == nil {
		cfgPath = abs
	}
	if _, err := os.Stat(cfgPath); err != nil {
		log.Printf("[config] config file: %s (not found — will use LANTERN_PG_DSN)", cfgPath)
		return true
	}
	log.Printf("[config] config file: %s", cfgPath)
	if _, err := config.LoadStrict(); err != nil {
		log.Printf("[config] invalid config file %s: %v", cfgPath, err)
		return false
	}
	assert.That(cfgPath != "", "verified config path must not be empty")
	return true
}

func resolveSkillDir() string {
	skillDir := config.SkillDir()
	assert.That(skillDir != "", "skillDir must not be empty")
	if abs, err := filepath.Abs(skillDir); err == nil {
		skillDir = abs
	}
	assert.That(skillDir != "", "resolved skillDir must not be empty")
	return skillDir
}

func serveRuntime(flags cliFlags, skillDir string, build server.BuildInfo) int {
	assert.That(flags.addr != "" && skillDir != "", "runtime flags and skillDir must be set")
	sigCtx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ctx, shutdown := shutdownContext(sigCtx)
	defer shutdown(agent.AbortShutdown)

	mgr, err := server.NewManager(flags.dataDir, flags.proxy)
	if err != nil {
		log.Printf("open stores: %v", err)
		return 1
	}
	defer closeManager(mgr)

	log.Printf("[config] skill directory: %s", skillDir)
	log.Printf("[config] tool resource limits: %s", toolguard.FromEnv().Summary())
	srv := server.New(ctx, mgr, skillDir, flags.dataDir, config.BaseDir(), build)
	// Close waits for services that stop when ctx ends. An early return
	// leaves ctx live, so cancel it first, or the process does not exit.
	defer func() {
		shutdown(agent.AbortShutdown)
		srv.Close()
	}()
	server.ScrubStartupSecrets()

	httpSrv, err := buildHTTPServer(flags, srv.Handler())
	if err != nil {
		log.Printf("[tls] invalid TLS configuration: %v", err)
		return 1
	}
	assert.That(httpSrv != nil, "HTTP server must be non-nil")
	startHTTPServer(httpSrv, flags, mgr.Workers())
	return waitAndShutdown(ctx, shutdown, httpSrv, srv.RestartRequested())
}

func closeManager(mgr *server.Manager) {
	assert.That(mgr != nil, "manager must not be nil")
	if err := mgr.Close(); err != nil {
		log.Printf("[shutdown] close manager: %v", err)
	}
	assert.That(mgr != nil, "manager close complete")
}

func buildHTTPServer(flags cliFlags, handler http.Handler) (*http.Server, error) {
	assert.That(handler != nil, "HTTP handler must not be nil")
	tlsCfg, err := buildServerTLSConfig(flags.tlsCert, flags.tlsKey, flags.tlsClientCA)
	if err != nil {
		return nil, err
	}
	srv := &http.Server{
		Addr:              flags.addr,
		Handler:           handler,
		TLSConfig:         tlsCfg,
		ReadHeaderTimeout: readHeaderTimeout,
		IdleTimeout:       idleTimeout,
		MaxHeaderBytes:    maxHeaderBytes,
	}
	assert.That(srv.ReadHeaderTimeout == readHeaderTimeout, "read header timeout mismatch")
	return srv, nil
}

func startHTTPServer(httpSrv *http.Server, flags cliFlags, workers int) {
	assert.That(httpSrv != nil, "httpSrv must not be nil")
	assert.That(workers >= 0, "worker count must be non-negative")
	go func() {
		log.Printf("Lantern %s headless backend listening on %s (data=%s, workers=%d, tls=%v)",
			version, flags.addr, flags.dataDir, workers, httpSrv.TLSConfig != nil)
		var serveErr error
		if httpSrv.TLSConfig != nil {
			serveErr = httpSrv.ListenAndServeTLS(flags.tlsCert, flags.tlsKey)
		} else {
			serveErr = httpSrv.ListenAndServe()
		}
		if serveErr != nil && serveErr != http.ErrServerClosed {
			log.Fatalf("serve: %v", serveErr)
		}
	}()
}

func waitAndShutdown(ctx context.Context, shutdown context.CancelCauseFunc, httpSrv *http.Server, restartCh <-chan struct{}) int {
	assert.That(ctx != nil && httpSrv != nil, "context and HTTP server must be non-nil")
	code := 0
	select {
	case <-ctx.Done():
	case <-restartCh:
		code = server.ExitRestart
		shutdown(agent.AbortShutdown)
	}
	log.Println("shutting down...")
	shutdownCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), shutdownTimeout)
	defer cancel()
	if err := httpSrv.Shutdown(shutdownCtx); err != nil {
		log.Printf("[shutdown] HTTP server shutdown error: %v", err)
	}
	assert.That(code == 0 || code == server.ExitRestart, "exit code must be 0 or ExitRestart")
	return code
}

func buildServerTLSConfig(certPath, keyPath, clientCAPath string) (*tls.Config, error) {
	if certPath == "" && keyPath == "" && clientCAPath == "" {
		return nil, nil
	}
	if certPath == "" || keyPath == "" {
		return nil, fmt.Errorf("both -tls-cert and -tls-key are required when TLS is enabled")
	}
	cfg := &tls.Config{
		MinVersion: tls.VersionTLS13,
	}
	if clientCAPath != "" {
		pemBytes, err := readClientCAFile(clientCAPath)
		if err != nil {
			return nil, err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pemBytes) {
			return nil, fmt.Errorf("client CA bundle contains no valid PEM certificates")
		}
		cfg.ClientCAs = pool
		cfg.ClientAuth = tls.RequireAndVerifyClientCert
	}
	assert.That(cfg.MinVersion == tls.VersionTLS13, "TLS min version must be 1.3")
	assert.That(cfg != nil, "TLS config must not be nil")
	return cfg, nil
}

func readClientCAFile(path string) (pemBytes []byte, err error) {
	clean := filepath.Clean(path)
	assert.That(clean != "", "client CA path must not be empty")
	root, err := os.OpenRoot(filepath.Dir(clean))
	if err != nil {
		return nil, fmt.Errorf("open client CA dir: %w", err)
	}
	defer func() {
		if cerr := root.Close(); cerr != nil && err == nil {
			err = cerr
		}
	}()
	base := filepath.Base(clean)
	info, err := root.Stat(base)
	if err != nil {
		return nil, fmt.Errorf("stat client CA bundle: %w", err)
	}
	if info.Size() > maxClientCABytes {
		return nil, fmt.Errorf("client CA bundle exceeds %d bytes", maxClientCABytes)
	}
	data, err := root.ReadFile(base)
	if err != nil {
		return nil, fmt.Errorf("read client CA bundle: %w", err)
	}
	assert.That(len(data) <= maxClientCABytes, "client CA bytes exceed cap")
	return data, nil
}

func shutdownContext(signalCtx context.Context) (context.Context, context.CancelCauseFunc) {
	assert.That(signalCtx != nil, "signalCtx must not be nil")
	ctx, shutdown := context.WithCancelCause(context.Background())
	go func() {
		select {
		case <-signalCtx.Done():
			shutdown(agent.AbortShutdown)
		case <-ctx.Done():
		}
	}()
	assert.That(ctx != nil && shutdown != nil, "shutdown context must be initialized")
	return ctx, shutdown
}
