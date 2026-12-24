package sandbox

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"time"
)

// recordingTarget accepts connections and records every byte it receives.
type recordingTarget struct {
	ln  net.Listener
	mu  sync.Mutex
	got []byte
}

func newRecordingTarget(t *testing.T) *recordingTarget {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	rt := &recordingTarget{ln: ln}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
				buf := make([]byte, 512)
				for {
					n, err := c.Read(buf)
					if n > 0 {
						rt.mu.Lock()
						rt.got = append(rt.got, buf[:n]...)
						rt.mu.Unlock()
					}
					if err != nil {
						return
					}
				}
			}()
		}
	}()
	t.Cleanup(func() { _ = ln.Close() })
	return rt
}

func (rt *recordingTarget) received() []byte {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	return append([]byte(nil), rt.got...)
}

// strictProbeProxy builds a strict egress proxy whose scope allows
// 203.0.113.10/32, routed to target, with rawPort relayed in full.
func strictProbeProxy(t *testing.T, target string, rawAllow map[string]struct{}, rate float64) string {
	t.Helper()
	pol, err := NewEgressPolicy("probe-1", nil, []string{"203.0.113.10/32"}, NewEgressLogger("probe-1", "", io.Discard))
	if err != nil {
		t.Fatal(err)
	}
	pol.Dialer = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if addr == "203.0.113.10:80" {
			var d net.Dialer
			return d.DialContext(ctx, network, target)
		}
		return nil, errors.New("connection refused")
	}
	p := NewEgressProxy(pol)
	p.Strict = true
	p.RawAllow = rawAllow
	p.SetSocksProbeRate(rate)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	go func() { _ = p.ServeSOCKS5(ctx, ln) }()
	t.Cleanup(func() { cancel(); _ = ln.Close() })
	return ln.Addr().String()
}

// socksConnect performs a SOCKS5 CONNECT to host:port and returns the reply
// code and the still-open connection.
func socksConnect(t *testing.T, proxy, host string, port int) (byte, net.Conn) {
	t.Helper()
	c, err := net.DialTimeout("tcp", proxy, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		t.Fatal(err)
	}
	greet := make([]byte, 2)
	if _, err := io.ReadFull(c, greet); err != nil {
		t.Fatal(err)
	}
	req := append([]byte{0x05, 0x01, 0x00, 0x03, byte(len(host))}, host...)
	req = binary.BigEndian.AppendUint16(req, uint16(port))
	if _, err := c.Write(req); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, 10)
	if _, err := io.ReadFull(c, reply); err != nil {
		c.Close()
		t.Fatalf("read SOCKS reply: %v", err)
	}
	return reply[1], c
}

// Connect-only: an open port reports success, the client's bytes never reach
// the target, and a closed port reports refused.
func TestStrictSocksConnectOnlyRelaysNothing(t *testing.T) {
	rt := newRecordingTarget(t)
	proxy := strictProbeProxy(t, rt.ln.Addr().String(), nil, 0)

	code, c := socksConnect(t, proxy, "203.0.113.10", 80)
	if code != 0x00 {
		t.Fatalf("open port reply %#x, want 0x00", code)
	}
	// The client believes it is connected and sends a request; the proxy must
	// relay none of it.
	_, _ = c.Write([]byte("GET / HTTP/1.0\r\nHost: x\r\n\r\n"))
	time.Sleep(300 * time.Millisecond)
	c.Close()
	if got := rt.received(); len(got) != 0 {
		t.Fatalf("target received %d bytes in connect-only mode: %q", len(got), got)
	}

	// A scoped but not-listening port is refused by the target: reported closed.
	code2, c2 := socksConnect(t, proxy, "203.0.113.10", 81)
	c2.Close()
	if code2 != 0x05 {
		t.Fatalf("closed port reply %#x, want 0x05 (refused)", code2)
	}
}

// A raw-allowed host:port still gets a full relay.
func TestStrictSocksRawAllowRelays(t *testing.T) {
	rt := newRecordingTarget(t)
	proxy := strictProbeProxy(t, rt.ln.Addr().String(), map[string]struct{}{"203.0.113.10:80": {}}, 0)
	code, c := socksConnect(t, proxy, "203.0.113.10", 80)
	if code != 0x00 {
		t.Fatalf("raw-allowed reply %#x, want 0x00", code)
	}
	_, _ = c.Write([]byte("hello-raw"))
	time.Sleep(300 * time.Millisecond)
	c.Close()
	got := rt.received()
	if string(got) != "hello-raw" {
		t.Fatalf("raw-allowed relay: target received %q, want \"hello-raw\"", got)
	}
}

// The connect-only dial is rate-limited.
func TestStrictSocksProbeRateLimit(t *testing.T) {
	rt := newRecordingTarget(t)
	proxy := strictProbeProxy(t, rt.ln.Addr().String(), nil, 2) // 2 connects/sec, burst 2
	codes := make([]byte, 0, 4)
	for i := 0; i < 4; i++ {
		code, c := socksConnect(t, proxy, "203.0.113.10", 80)
		c.Close()
		codes = append(codes, code)
	}
	limited := 0
	for _, c := range codes {
		if c == 0x01 {
			limited++
		}
	}
	if limited == 0 {
		t.Fatalf("no connect was rate-limited across 4 rapid probes: %v", codes)
	}
}

func TestSocksProbeRateFromEnv(t *testing.T) {
	if r, ok := SocksProbeRateFromEnv(""); !ok || r != DefaultSocksProbeRate {
		t.Fatalf("empty: %v %v", r, ok)
	}
	if r, ok := SocksProbeRateFromEnv("5"); !ok || r != 5 {
		t.Fatalf("5: %v %v", r, ok)
	}
	if _, ok := SocksProbeRateFromEnv("fast"); ok {
		t.Fatal("non-numeric accepted")
	}
	if rl := newRateLimiter(-1); rl != nil {
		t.Fatal("negative rate should disable the limiter")
	}
	if !(*rateLimiter)(nil).allow() {
		t.Fatal("nil limiter must allow")
	}
}
