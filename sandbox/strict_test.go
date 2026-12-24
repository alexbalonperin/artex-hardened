package sandbox

import (
	"bufio"
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"
)

// strictChain is captureChain with a strict first leg and a direct leg that
// admits only the recorder. It returns the first leg's address too.
func strictChain(t *testing.T, pol *EgressPolicy, rawAllow string) (*http.Client, *fakeRecorder, string, string) {
	t.Helper()
	serve := func(h http.Handler) net.Listener {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		srv := &http.Server{Handler: h, ReadHeaderTimeout: 5 * time.Second}
		go func() { _ = srv.Serve(ln) }()
		t.Cleanup(func() { _ = srv.Close() })
		return ln
	}
	direct := NewEgressProxy(pol)
	direct.LogPrefix = "capture-"
	direct.AllowPeer = func(a netip.Addr) bool { return a == netip.MustParseAddr("127.0.0.1") }
	directLn := serve(direct)
	_, directPort, _ := net.SplitHostPort(directLn.Addr().String())
	port, _ := strconv.Atoi(directPort)
	rec := &fakeRecorder{t: t, direct: directLn.Addr().String()}
	recLn := serve(rec)

	leg1 := NewEgressProxy(pol)
	leg1.Capture = &CaptureChain{Upstream: recLn.Addr().String(), DirectPort: port, Token: testCaptureToken}
	leg1.Strict = true
	raw, err := ParseRawAllow(rawAllow)
	if err != nil {
		t.Fatal(err)
	}
	leg1.RawAllow = raw
	leg1Ln := serve(leg1)

	pu, _ := url.Parse("http://" + leg1Ln.Addr().String())
	client := &http.Client{
		Transport: &http.Transport{
			Proxy:             http.ProxyURL(pu),
			TLSClientConfig:   &tls.Config{InsecureSkipVerify: true}, // the test target's own certificate
			DisableKeepAlives: true,
		},
		Timeout: 10 * time.Second,
	}
	return client, rec, leg1Ln.Addr().String(), directLn.Addr().String()
}

func recorderSaw(rec *fakeRecorder, want string) bool {
	seen, _ := rec.requests()
	for _, s := range seen {
		if s == want {
			return true
		}
	}
	return false
}

func TestStrictAllowsTLSAndHTTPThroughTheRecorder(t *testing.T) {
	pol, _ := captureTestPolicy(t)
	client, rec, _, _ := strictChain(t, pol, "")
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "plain") }))
	defer plain.Close()
	secure := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "tls") }))
	defer secure.Close()
	_, pp, _ := net.SplitHostPort(strings.TrimPrefix(plain.URL, "http://"))
	_, sp, _ := net.SplitHostPort(strings.TrimPrefix(secure.URL, "https://"))
	for u, want := range map[string]string{
		"http://allowed.example:" + pp + "/p":  "plain",
		"https://allowed.example:" + sp + "/s": "tls",
	} {
		resp, err := client.Get(u)
		if err != nil {
			t.Fatalf("%s: %v", u, err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if string(b) != want {
			t.Fatalf("%s: %q, want %q", u, b, want)
		}
	}
	if !recorderSaw(rec, "CONNECT allowed.example:"+sp) {
		t.Fatal("TLS tunnel did not go through the recorder")
	}
}

// connectRaw opens a CONNECT tunnel through the proxy at proxyAddr and
// returns the connection after the proxy's 200.
func connectRaw(t *testing.T, proxyAddr, target string) net.Conn {
	t.Helper()
	c, err := net.DialTimeout("tcp", proxyAddr, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.WriteString(c, "CONNECT "+target+" HTTP/1.1\r\nHost: "+target+"\r\n\r\n")
	br := bufio.NewReader(c)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("CONNECT %s: %v %v", target, resp, err)
	}
	return c
}

// A tunnel that does not open with TLS or an HTTP request line is closed and
// the target is never dialled; a raw-allowed host:port passes.
func TestStrictClosesNonHTTPTunnels(t *testing.T) {
	old := tunnelSniffTimeout
	tunnelSniffTimeout = 500 * time.Millisecond
	t.Cleanup(func() { tunnelSniffTimeout = old })

	accepted := make(chan string, 8)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
				b := make([]byte, 64)
				n, _ := c.Read(b)
				accepted <- string(b[:n])
			}()
		}
	}()
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	target := "allowed.example:" + port

	pol, logFile := captureTestPolicy(t)
	_, rec, leg1, _ := strictChain(t, pol, "")

	// A client protocol that is not HTTP (an SSH banner).
	c := connectRaw(t, leg1, target)
	_, _ = io.WriteString(c, "SSH-2.0-OpenSSH_9.9\r\n")
	_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := c.Read(make([]byte, 1)); err == nil {
		t.Fatal("non-HTTP tunnel stayed open")
	}
	c.Close()
	// A server-speaks-first protocol: the client sends nothing.
	c = connectRaw(t, leg1, target)
	_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := c.Read(make([]byte, 1)); err == nil {
		t.Fatal("silent tunnel stayed open")
	}
	c.Close()
	select {
	case got := <-accepted:
		t.Fatalf("target was dialled and got %q", got)
	case <-time.After(300 * time.Millisecond):
	}
	if recorderSaw(rec, "CONNECT "+target) {
		t.Fatal("refused tunnel reached the recorder")
	}
	denied := 0
	for _, e := range auditEntries(t, logFile) {
		if e.Decision == EgressDecisionStrict {
			denied++
		}
	}
	if denied < 2 {
		t.Fatalf("audit has %d strict denials, want 2", denied)
	}

	// The same bytes pass for a raw-allowed host:port.
	_, _, leg1Raw, _ := strictChain(t, pol, target)
	c = connectRaw(t, leg1Raw, target)
	_, _ = io.WriteString(c, "SSH-2.0-OpenSSH_9.9\r\n")
	select {
	case got := <-accepted:
		if !strings.HasPrefix(got, "SSH-2.0") {
			t.Fatalf("raw-allowed target got %q", got)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("raw-allowed tunnel never reached the target")
	}
	c.Close()
}

func TestStrictRefusesSOCKSAndUnchainedHTTP(t *testing.T) {
	pol, _ := captureTestPolicy(t)
	p := NewEgressProxy(pol)
	p.Strict = true
	p.Capture = &CaptureChain{Upstream: "127.0.0.1:1", DirectPort: 1, Token: testCaptureToken}

	sln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = p.ServeSOCKS5(ctx, sln) }()
	c, err := net.Dial("tcp", sln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_, _ = c.Write([]byte{0x05, 0x01, 0x00})
	greet := make([]byte, 2)
	if _, err := io.ReadFull(c, greet); err != nil {
		t.Fatal(err)
	}
	host := "allowed.example"
	req := append([]byte{0x05, 0x01, 0x00, 0x03, byte(len(host))}, host...)
	req = append(req, 0x00, 0x16) // port 22
	_, _ = c.Write(req)
	reply := make([]byte, 2)
	if _, err := io.ReadFull(c, reply); err != nil {
		t.Fatal(err)
	}
	if reply[1] != 0x02 {
		t.Fatalf("SOCKS5 reply %#x, want 0x02 (not allowed by ruleset)", reply[1])
	}

	// An absolute https:// URL on the plain proxy port would skip the recorder.
	rr := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "https://allowed.example/x", nil)
	p.ServeHTTP(rr, r)
	if rr.Code != http.StatusForbidden {
		t.Fatalf("unchained https request: %d, want 403", rr.Code)
	}
}

// The capture direct leg refuses every client but the recording proxy.
func TestDirectLegServesOnlyTheRecorder(t *testing.T) {
	pol, _ := captureTestPolicy(t)
	p := NewEgressProxy(pol)
	p.AllowPeer = func(a netip.Addr) bool { return a == netip.MustParseAddr("10.9.9.9") }
	rr := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodConnect, "allowed.example:443", nil)
	r.RemoteAddr = "172.30.0.5:40000" // a worker
	p.ServeHTTP(rr, r)
	if rr.Code != http.StatusForbidden {
		t.Fatalf("worker on the direct leg: %d, want 403", rr.Code)
	}
}

func TestSniffTunnel(t *testing.T) {
	cases := map[string]tunnelKind{
		"\x16\x03\x01\x02\x00":                        tunnelTLS,
		"GET / HTTP/1.1\r\nHost: a\r\n\r\n":           tunnelHTTP,
		"DELETE /x HTTP/1.0\r\n":                      tunnelHTTP,
		"M-SEARCH * HTTP/1.1\r\n":                     tunnelHTTP,
		"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n":            tunnelOther,
		"SSH-2.0-OpenSSH_9.9\r\n":                     tunnelOther,
		"\x16\x01":                                    tunnelOther,
		"get / http/1.1\r\n":                          tunnelOther,
		"GET / HTTP/1.1":                              tunnelOther, // no line end before EOF
		"\x00\x00\x00\x08\x04\xd2\x16\x2f":            tunnelOther, // PostgreSQL SSLRequest
		strings.Repeat("A", tunnelSniffMax+10) + "\n": tunnelOther,
	}
	for in, want := range cases {
		if got := sniffTunnel(bufio.NewReader(strings.NewReader(in))); got != want {
			t.Errorf("%q: got %d want %d", in[:min(len(in), 30)], got, want)
		}
	}
}

func TestParseRawAllow(t *testing.T) {
	m, err := ParseRawAllow("db.target.example:5432, [::ffff:10.0.0.1]:22")
	if err != nil {
		t.Fatal(err)
	}
	p := &EgressProxy{RawAllow: m}
	if !p.rawAllowed("DB.Target.Example.", 5432) || !p.rawAllowed("10.0.0.1", 22) || p.rawAllowed("db.target.example", 5433) {
		t.Fatalf("raw allow matching wrong: %v", m)
	}
	for _, bad := range []string{"db.example", "db.example:0", "db.example:x", ":22"} {
		if _, err := ParseRawAllow(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}
