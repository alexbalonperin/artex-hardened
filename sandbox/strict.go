package sandbox

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Strict mode is the egress proxy's half of the action policy
// (package actionpolicy). The recording proxy decides which HTTP actions a
// request may take, so in strict mode nothing may reach a target without
// passing through it as readable HTTP:
//
//   - a CONNECT tunnel must open with a TLS handshake or an HTTP request line;
//     anything else (SSH, SMB, a database protocol, a server-speaks-first
//     protocol) is closed before the target is dialled,
//   - SOCKS5 is connect-only: the dial reports the port open or closed and
//     nothing is relayed, so a firewall gap is proven without the agent
//     sending the target a byte (see "Connect-only SOCKS" below),
//   - a request the proxy cannot hand to the recording proxy is refused,
//   - the capture direct leg serves the recording proxy only.
//
// Host:port pairs in ARTEX_RAW_ALLOW are the operator's exceptions to the
// first two rules: they pass as raw TCP, scope-checked but not action-checked.
const (
	// EnvActionPolicy turns strict mode on when it is "enforce".
	EnvActionPolicy = "ARTEX_ACTION_POLICY"
	// EnvRawAllow lists host:port pairs (comma separated) allowed as raw TCP.
	EnvRawAllow = "ARTEX_RAW_ALLOW"

	// EgressDecisionStrict is logged for a connection strict mode refused.
	EgressDecisionStrict = "deny_strict"

	tunnelSniffMax = 16 << 10
)

// tunnelSniffTimeout bounds the wait for a tunnel's first bytes.
var tunnelSniffTimeout = 15 * time.Second

// StrictFromEnv reports whether EnvActionPolicy asks for enforcement.
func StrictFromEnv(v string) bool { return strings.EqualFold(strings.TrimSpace(v), "enforce") }

// ParseRawAllow parses EnvRawAllow. Every entry must be host:port.
func ParseRawAllow(raw string) (map[string]struct{}, error) {
	out := map[string]struct{}{}
	for _, e := range ParseCSV(raw) {
		host, port, err := net.SplitHostPort(e)
		if err != nil {
			return nil, fmt.Errorf("%s entry %q: want host:port", EnvRawAllow, e)
		}
		n, err := strconv.Atoi(port)
		if err != nil || n <= 0 || n > 65535 || host == "" {
			return nil, fmt.Errorf("%s entry %q: want host:port", EnvRawAllow, e)
		}
		out[rawKey(host, n)] = struct{}{}
	}
	return out, nil
}

func rawKey(host string, port int) string {
	h := strings.TrimSuffix(strings.ToLower(strings.Trim(host, "[]")), ".")
	if a, err := netip.ParseAddr(h); err == nil {
		h = a.Unmap().String()
	}
	return net.JoinHostPort(h, strconv.Itoa(port))
}

func (p *EgressProxy) rawAllowed(host string, port int) bool {
	_, ok := p.RawAllow[rawKey(host, port)]
	return ok
}

type tunnelKind int

const (
	tunnelOther tunnelKind = iota
	tunnelTLS
	tunnelHTTP
)

var httpRequestLine = regexp.MustCompile(`^[A-Z][A-Z-]{2,15} [^ ]+ HTTP/1\.[01]$`)

// sniffTunnel classifies the first bytes a client sends into a tunnel
// without consuming them. A client that sends nothing before the read
// deadline (a protocol where the server speaks first) is tunnelOther.
func sniffTunnel(br *bufio.Reader) tunnelKind {
	b, err := br.Peek(1)
	if err != nil {
		return tunnelOther
	}
	if b[0] == 0x16 { // TLS handshake record, then the 0x03 major version
		if h, err := br.Peek(3); err == nil && h[1] == 0x03 {
			return tunnelTLS
		}
		return tunnelOther
	}
	for n := 1; n <= tunnelSniffMax; n = br.Buffered() + 1 {
		buf, err := br.Peek(n)
		if i := bytes.IndexByte(buf, '\n'); i >= 0 {
			if httpRequestLine.Match(bytes.TrimRight(buf[:i], "\r")) {
				return tunnelHTTP
			}
			return tunnelOther
		}
		if err != nil {
			return tunnelOther
		}
	}
	return tunnelOther
}

// PeerCheck returns an AllowPeer function that admits only the addresses host
// resolves to: the recording proxy, for the capture direct leg. Lookups are
// cached for a few seconds; a failed lookup admits nobody.
func PeerCheck(host string) func(netip.Addr) bool {
	var (
		mu      sync.Mutex
		addrs   []netip.Addr
		fetched time.Time
	)
	return func(peer netip.Addr) bool {
		mu.Lock()
		defer mu.Unlock()
		if time.Since(fetched) > 5*time.Second {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			got, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
			cancel()
			addrs, fetched = nil, time.Now()
			if err == nil {
				for _, a := range got {
					addrs = append(addrs, a.Unmap())
				}
			}
		}
		for _, a := range addrs {
			if a == peer.Unmap() {
				return true
			}
		}
		return false
	}
}

func (p *EgressProxy) peerRefused(remoteAddr string) bool {
	if p.AllowPeer == nil {
		return false
	}
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		return true
	}
	ip, err := netip.ParseAddr(host)
	return err != nil || !p.AllowPeer(ip.Unmap())
}

// connectStrict serves an allowed CONNECT in strict mode: it answers the
// client, checks that the tunnel opens with TLS or an HTTP request line, and
// only then opens the recording-proxy chain. A refused tunnel never dials
// the target.
func (p *EgressProxy) connectStrict(w http.ResponseWriter, r *http.Request, pol *EgressPolicy, host string, port int, addr netip.Addr, callToken string) {
	proto := p.proto("https-connect")
	if p.Capture == nil {
		pol.logDecision(host, port, addr.String(), proto, EgressDecisionStrict, 0)
		http.Error(w, "egress denied: strict mode needs the recording proxy chain", http.StatusForbidden)
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijacking unsupported", http.StatusInternalServerError)
		return
	}
	clientConn, buf, err := hj.Hijack()
	if err != nil {
		return
	}
	defer clientConn.Close()
	if _, err := io.WriteString(clientConn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}
	br := bufio.NewReaderSize(buf.Reader, tunnelSniffMax)
	if !p.rawAllowed(host, port) {
		_ = clientConn.SetReadDeadline(time.Now().Add(tunnelSniffTimeout))
		kind := sniffTunnel(br)
		_ = clientConn.SetReadDeadline(time.Time{})
		if kind == tunnelOther {
			pol.logDecision(host, port, addr.String(), proto, EgressDecisionStrict, 0)
			return
		}
	}
	// The request context is not usable after Hijack: the server may cancel it
	// once it hands the connection over. Keep its values, drop its cancellation.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 30*time.Second)
	defer cancel()
	up, err := p.Capture.connect(ctx, net.JoinHostPort(host, strconv.Itoa(port)), callToken)
	if err != nil {
		decision := EgressDecisionCaptureError
		if errors.Is(err, context.Canceled) {
			decision = EgressDecisionCancelled
		}
		pol.logDecision(host, port, addr.String(), proto, decision, 0)
		return
	}
	defer up.Close()
	n := relayBidirectional(clientConn, br, up)
	pol.logDecision(host, port, addr.String(), proto, "allow", n)
}

// Connect-only SOCKS (probe mode)
//
// In strict mode a SOCKS5 CONNECT is completed as far as the TCP handshake to
// the target, so a scanner learns open from closed, and then nothing is
// relayed in either direction. The agent cannot send a single application
// byte to the target, so it cannot log in, send a command or exploit a
// service: only the firewall/reachability fact is exposed. ARTEX_RAW_ALLOW
// host:port pairs still get a full relay; ADB endpoints keep their filtered
// relay. The dial is a bare connect scan, so it is rate-limited.
const (
	// EnvSocksProbeRate caps connect-only SOCKS dials per second (0 or unset
	// uses the default; negative disables the limit).
	EnvSocksProbeRate = "ARTEX_SOCKS_PROBE_RATE"
	// DefaultSocksProbeRate is the per-second cap when none is configured.
	DefaultSocksProbeRate = 20.0

	// EgressDecisionProbe records a connect-only SOCKS dial: the port was
	// reached and reported, and no byte was relayed.
	EgressDecisionProbe = "allow_probe"
	// EgressDecisionRateLimited records a connect-only dial refused by the rate
	// limiter before the target was touched.
	EgressDecisionRateLimited = "rate_limited"
)

// SocksProbeRateFromEnv parses EnvSocksProbeRate. ok is false when the value is
// not a number, so the caller can fail closed on a misconfiguration.
func SocksProbeRateFromEnv(v string) (rate float64, ok bool) {
	v = strings.TrimSpace(v)
	if v == "" {
		return DefaultSocksProbeRate, true
	}
	f, err := strconv.ParseFloat(v, 64)
	if err != nil {
		return 0, false
	}
	return f, true
}

// SetSocksProbeRate installs the connect-only dial limiter. A rate <= 0 leaves
// it unlimited.
func (p *EgressProxy) SetSocksProbeRate(perSec float64) {
	p.socksProbeLimiter = newRateLimiter(perSec)
}

// isADBTarget reports whether host:port is a configured ADB endpoint, checked
// before dialling so ADB is neither rate-limited nor reduced to a probe. ADB
// endpoints are exact ip:port, so the SOCKS target is an IP literal.
func (p *EgressProxy) isADBTarget(host string, port int) bool {
	if p.Policy == nil || len(p.Policy.ADBEndpoints) == 0 {
		return false
	}
	addr, err := netip.ParseAddr(strings.Trim(host, "[]"))
	if err != nil {
		return false
	}
	return p.Policy.IsADBEndpoint(addr.Unmap(), port)
}

// rateLimiter is a token bucket: `rate` tokens per second, burst `rate`.
type rateLimiter struct {
	mu     sync.Mutex
	tokens float64
	max    float64
	rate   float64
	last   time.Time
}

func newRateLimiter(perSec float64) *rateLimiter {
	if perSec <= 0 {
		return nil
	}
	return &rateLimiter{tokens: perSec, max: perSec, rate: perSec, last: time.Now()}
}

// allow reports whether one event may proceed now, spending a token if so. A
// nil limiter allows everything.
func (r *rateLimiter) allow() bool {
	if r == nil {
		return true
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	now := time.Now()
	r.tokens += now.Sub(r.last).Seconds() * r.rate
	if r.tokens > r.max {
		r.tokens = r.max
	}
	r.last = now
	if r.tokens >= 1 {
		r.tokens--
		return true
	}
	return false
}
