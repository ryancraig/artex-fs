package server

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/proxy"

	"github.com/infrashift/lantern/traffic"
)

// forwardProxyHeaderTimeout limits the time to read the headers of one
// request. A local client sends its headers at once, so the limit only stops
// a client that hangs.
const forwardProxyHeaderTimeout = 30 * time.Second

// dynamicForwardProxy is a stable local proxy without credentials. Each request
// reads the current upstream, so a switch of the pool does not rebuild agents
// or MCP.
type dynamicForwardProxy struct {
	ln      net.Listener
	addr    string
	current func() string // semscope: allow(NASA-P10-09) the manager gives this callback so that each request reads the current upstream
	direct  func() bool   // semscope: allow(NASA-P10-09) the manager gives this callback so that each request reads the current direct mode
	scope   traffic.TargetChecker
	server  *http.Server
	once    sync.Once
	mu      sync.Mutex
	conns   map[net.Conn]struct{}
	ctx     context.Context
	cancel  context.CancelFunc
}

func newDynamicForwardProxy(current func() string) (*dynamicForwardProxy, error) { // semscope: allow(NASA-P10-09) the manager gives this callback so that each request reads the current upstream
	ctx, cancel := context.WithCancel(context.Background())
	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		cancel()
		return nil, err
	}
	p := &dynamicForwardProxy{ln: ln, addr: "http://" + ln.Addr().String(), current: current, direct: func() bool { return true }, conns: map[net.Conn]struct{}{}, ctx: ctx, cancel: cancel}
	p.server = &http.Server{
		Handler:           http.HandlerFunc(p.serveHTTP),
		BaseContext:       func(net.Listener) context.Context { return ctx },
		ReadHeaderTimeout: forwardProxyHeaderTimeout,
	}
	go p.serve(ln)
	return p, nil
}

// serve accepts the connections of the proxy until Close.
func (p *dynamicForwardProxy) serve(ln net.Listener) {
	if err := p.server.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Printf("[forward-proxy] serve: %v", err)
	}
}

// logProxyErr logs an error of the forward proxy. It does not log the error of
// a closed connection, because that is the normal end of a tunnel.
func logProxyErr(what string, err error) {
	if err != nil && !errors.Is(err, net.ErrClosed) {
		log.Printf("[forward-proxy] %s: %v", what, err)
	}
}

// Addr gives the URL of the local proxy, or "" for a nil proxy.
func (p *dynamicForwardProxy) Addr() string {
	if p == nil {
		return ""
	}
	return p.addr
}

// Close stops the proxy and closes all open connections. Only the first call
// does the work, and it gives the error of the server close.
func (p *dynamicForwardProxy) Close() error {
	if p == nil {
		return nil
	}
	var err error
	p.once.Do(func() {
		p.cancel()
		p.mu.Lock()
		for c := range p.conns {
			logProxyErr("close connection", c.Close())
		}
		p.conns = nil
		p.mu.Unlock()
		err = p.server.Close()
	})
	return err
}

// track adds c to the open connections, so that Close can close it.
func (p *dynamicForwardProxy) track(c net.Conn) {
	if c == nil {
		return
	}
	p.mu.Lock()
	if p.conns != nil {
		p.conns[c] = struct{}{}
	}
	p.mu.Unlock()
}

// untrack removes c from the open connections.
func (p *dynamicForwardProxy) untrack(c net.Conn) {
	if c == nil {
		return
	}
	p.mu.Lock()
	delete(p.conns, c)
	p.mu.Unlock()
}

func (p *dynamicForwardProxy) serveHTTP(w http.ResponseWriter, r *http.Request) {
	if p.scope != nil {
		if reason := traffic.CheckRequestTarget(p.scope, r); reason != "" {
			http.Error(w, "Lantern scope policy: "+reason, http.StatusForbidden)
			return
		}
	}
	if r.Method == http.MethodConnect {
		p.serveConnect(w, r)
		return
	}
	up := strings.TrimSpace(p.current())
	if up == "" && p.direct != nil && !p.direct() {
		http.Error(w, "proxy unavailable", http.StatusBadGateway)
		return
	}
	tr, err := upstreamTransport(up)
	if err != nil {
		http.Error(w, "proxy unavailable", http.StatusBadGateway)
		return
	}
	defer tr.CloseIdleConnections()
	resp, err := tr.RoundTrip(outboundRequest(r))
	if err != nil {
		http.Error(w, "proxy unavailable", http.StatusBadGateway)
		return
	}
	for k, vv := range resp.Header {
		for _, v := range vv {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	_, copyErr := io.Copy(w, resp.Body)
	logProxyErr("copy response", copyErr)
	logProxyErr("close response body", resp.Body.Close())
}

// upstreamTransport gives a transport that sends requests to the upstream
// proxy up, or directly when up is "".
func upstreamTransport(up string) (*http.Transport, error) {
	tr := &http.Transport{Proxy: nil}
	if up != "" {
		u, err := url.Parse(up)
		if err != nil {
			return nil, err
		}
		if err := setTransportUpstream(tr, u); err != nil {
			return nil, err
		}
	}
	tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	return tr, nil
}

// setTransportUpstream sets tr to use the upstream proxy u: a SOCKS5 dialer
// for a socks5 scheme, else an HTTP proxy.
func setTransportUpstream(tr *http.Transport, u *url.URL) error {
	if !strings.HasPrefix(strings.ToLower(u.Scheme), "socks5") {
		tr.Proxy = http.ProxyURL(u)
		return nil
	}
	d, err := socksDialer(u)
	if err != nil {
		return err
	}
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		return dialProxyContext(ctx, d, network, addr)
	}
	return nil
}

// outboundRequest gives a copy of r for the upstream, with an absolute URL and
// without the Proxy-Authorization header.
func outboundRequest(r *http.Request) *http.Request {
	rr := r.Clone(r.Context())
	if !rr.URL.IsAbs() {
		rr.URL.Scheme = "http"
		rr.URL.Host = r.Host
	}
	rr.RequestURI = ""
	for k := range rr.Header {
		if strings.EqualFold(k, "Proxy-Authorization") {
			rr.Header.Del(k)
		}
	}
	return rr
}

func (p *dynamicForwardProxy) serveConnect(w http.ResponseWriter, r *http.Request) {
	up := strings.TrimSpace(p.current())
	if up == "" && p.direct != nil && !p.direct() {
		http.Error(w, "proxy unavailable", http.StatusBadGateway)
		return
	}
	conn, err := dialUpstream(r.Context(), up, r.Host)
	if err != nil {
		http.Error(w, "proxy unavailable", http.StatusBadGateway)
		return
	}
	h, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "proxy unavailable", http.StatusInternalServerError)
		return
	}
	client, rw, err := h.Hijack()
	if err != nil {
		return
	}
	p.tunnel(client, rw, conn)
}

// dialUpstream connects to target: directly when up is "", else through the
// SOCKS5 or HTTP proxy up.
func dialUpstream(ctx context.Context, up, target string) (net.Conn, error) {
	if up == "" {
		return (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, "tcp", target)
	}
	u, err := url.Parse(up)
	if err != nil {
		return nil, err
	}
	if !strings.HasPrefix(strings.ToLower(u.Scheme), "socks5") {
		return dialHTTPConnect(ctx, u, target)
	}
	d, err := socksDialer(u)
	if err != nil {
		return nil, err
	}
	return dialProxyContext(ctx, d, "tcp", target)
}

// tunnel tells the client that the tunnel is open, then copies bytes in both
// directions until one direction ends.
func (p *dynamicForwardProxy) tunnel(client net.Conn, rw *bufio.ReadWriter, conn net.Conn) {
	p.track(client)
	defer p.untrack(client)
	p.track(conn)
	defer p.untrack(conn)
	defer func() { logProxyErr("close client", client.Close()) }()
	defer func() { logProxyErr("close upstream", conn.Close()) }()
	if _, err := rw.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		logProxyErr("write tunnel answer", err)
		return
	}
	if err := rw.Flush(); err != nil {
		logProxyErr("flush tunnel answer", err)
		return
	}
	clientReader := io.Reader(client)
	if rw.Reader != nil && rw.Reader.Buffered() > 0 {
		clientReader = io.MultiReader(rw.Reader, client)
	}
	done := make(chan struct{}, 2)
	go pipeTunnel(conn, clientReader, done)
	go pipeTunnel(client, conn, done)
	<-done
}

// pipeTunnel copies src to dst, closes dst, and signals done.
func pipeTunnel(dst net.Conn, src io.Reader, done chan<- struct{}) {
	_, err := io.Copy(dst, src)
	logProxyErr("copy tunnel", err)
	logProxyErr("close tunnel side", dst.Close())
	done <- struct{}{}
}

// proxyPassword gives the password of the proxy URL, or "" if it has none.
func proxyPassword(u *url.URL) string {
	if pw, ok := u.User.Password(); ok {
		return pw
	}
	return ""
}

func socksDialer(u *url.URL) (proxy.Dialer, error) {
	var auth *proxy.Auth
	if u.User != nil {
		auth = &proxy.Auth{User: u.User.Username(), Password: proxyPassword(u)}
	}
	return proxy.SOCKS5("tcp", u.Host, auth, &net.Dialer{Timeout: 10 * time.Second})
}

func dialProxyContext(ctx context.Context, d proxy.Dialer, network, addr string) (net.Conn, error) {
	if cd, ok := d.(proxy.ContextDialer); ok {
		return cd.DialContext(ctx, network, addr)
	}
	type result struct {
		c   net.Conn
		err error
	}
	ch := make(chan result, 1)
	go func() { c, err := d.Dial(network, addr); ch <- result{c, err} }()
	select {
	case r := <-ch:
		return r.c, r.err
	case <-ctx.Done():
		go func() {
			r := <-ch
			if r.c != nil {
				logProxyErr("close late connection", r.c.Close())
			}
		}()
		return nil, ctx.Err()
	}
}

type bufferedConn struct {
	net.Conn
	reader *bufio.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) { return c.reader.Read(p) }

func dialHTTPConnect(ctx context.Context, u *url.URL, target string) (net.Conn, error) {
	d := &net.Dialer{Timeout: 10 * time.Second}
	addr := u.Host
	if !strings.Contains(addr, ":") {
		addr += ":80"
	}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	if strings.EqualFold(u.Scheme, "https") {
		tlsConn := tls.Client(conn, &tls.Config{ServerName: u.Hostname(), MinVersion: tls.VersionTLS12})
		if err = tlsConn.HandshakeContext(ctx); err != nil {
			logProxyErr("close upstream", tlsConn.Close())
			return nil, err
		}
		conn = tlsConn
	}
	br := bufio.NewReadWriter(bufio.NewReader(conn), bufio.NewWriter(conn))
	if err = writeConnectRequest(br.Writer, u, target); err != nil {
		logProxyErr("close upstream", conn.Close())
		return nil, err
	}
	resp, err := readConnectResponse(ctx, conn, br.Reader)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode/100 != 2 {
		logProxyErr("close upstream", conn.Close())
		logProxyErr("close CONNECT body", resp.Body.Close())
		return nil, fmt.Errorf("upstream CONNECT: %s", resp.Status)
	}
	return &bufferedConn{Conn: conn, reader: br.Reader}, nil
}

// writeConnectRequest writes the CONNECT request for target to the upstream
// proxy u and flushes it.
func writeConnectRequest(bw *bufio.Writer, u *url.URL, target string) error {
	var head strings.Builder
	fmt.Fprintf(&head, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n", target, target)
	if u.User != nil {
		req := &http.Request{Header: http.Header{}}
		req.SetBasicAuth(u.User.Username(), proxyPassword(u))
		fmt.Fprintf(&head, "Proxy-Authorization: %s\r\n", req.Header.Get("Authorization"))
	}
	head.WriteString("\r\n")
	if _, err := bw.WriteString(head.String()); err != nil {
		return err
	}
	return bw.Flush()
}

// readConnectResponse reads the answer of the upstream proxy to CONNECT. It
// waits a maximum of 10 seconds, and it stops when ctx ends. On an error it
// closes conn.
func readConnectResponse(ctx context.Context, conn net.Conn, br *bufio.Reader) (*http.Response, error) {
	deadline := time.Now().Add(10 * time.Second)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	if err := conn.SetReadDeadline(deadline); err != nil {
		logProxyErr("close upstream", conn.Close())
		return nil, err
	}
	// A cancel of ctx closes conn, so the read stops at once.
	stop := context.AfterFunc(ctx, func() { logProxyErr("close upstream", conn.Close()) })
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if !stop() {
		// ctx ended and the callback closed conn.
		if resp != nil {
			logProxyErr("close CONNECT body", resp.Body.Close())
		}
		return nil, ctx.Err()
	}
	if err != nil {
		logProxyErr("close upstream", conn.Close())
		return nil, err
	}
	if err := conn.SetReadDeadline(time.Time{}); err != nil {
		logProxyErr("close upstream", conn.Close())
		logProxyErr("close CONNECT body", resp.Body.Close())
		return nil, err
	}
	return resp, nil
}
