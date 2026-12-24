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
//   - SOCKS5 is refused, because it is never chained to the recording proxy,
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
