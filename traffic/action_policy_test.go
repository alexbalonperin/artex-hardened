package traffic

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/actionpolicy"
	"github.com/gorilla/websocket"
)

// upstreamLog records every request that reached the target.
type upstreamLog struct {
	mu   sync.Mutex
	seen []string
}

func (u *upstreamLog) add(s string) { u.mu.Lock(); u.seen = append(u.seen, s); u.mu.Unlock() }
func (u *upstreamLog) has(s string) bool {
	u.mu.Lock()
	defer u.mu.Unlock()
	for _, x := range u.seen {
		if x == s {
			return true
		}
	}
	return false
}

func policyFor(t *testing.T, mode actionpolicy.Mode, doc string) *actionpolicy.Enforcer {
	t.Helper()
	p, err := actionpolicy.Parse([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	return actionpolicy.NewStatic(mode, p)
}

const testPolicy = `{
  "version": 1,
  "read_deny_paths": ["/delete"],
  "grants": [{"id": "g1", "task_id": "*", "host": "localhost", "methods": ["POST"],
    "path_prefix": "/api/login", "expires_at": "2099-01-01T00:00:00Z",
    "approved_by": ["alex"], "reason": "login flow"}]
}`

func send(t *testing.T, c *http.Client, method, u string, hdr map[string]string) (int, string) {
	t.Helper()
	req, err := http.NewRequest(method, u, strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := c.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, u, err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

// Reads pass, writes need a grant, and a refused request never reaches the
// target: over plain HTTP and inside an intercepted TLS tunnel alike.
func TestActionPolicyRefusesUngrantedWrites(t *testing.T) {
	var log upstreamLog
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		log.add(r.Header.Get("X-Case"))
		_, _ = io.WriteString(w, "ok")
	})
	plain := httptest.NewServer(handler)
	defer plain.Close()
	secure := httptest.NewTLSServer(handler)
	defer secure.Close()

	tr, _, proxyURL := startProxy(t)
	tr.SetActionPolicy(policyFor(t, actionpolicy.ModeEnforce, testPolicy))
	c := proxyClient(t, tr, proxyURL)

	n := 0
	for _, base := range []string{localhostURL(plain.URL), localhostURL(secure.URL)} {
		cases := []struct {
			method, path string
			hdr          map[string]string
			want         int
		}{
			{"GET", "/users", nil, 200},
			{"DELETE", "/users/1", nil, 403},
			{"POST", "/api/login", nil, 200},
			{"POST", "/api/users", nil, 403},
			{"POST", "/api/login/../users", nil, 403},
			{"POST", "/api/login", map[string]string{"X-HTTP-Method-Override": "DELETE"}, 403},
			{"GET", "/admin/delete", nil, 403},
			{"PATCH", "/api/login", nil, 403},
		}
		for _, c2 := range cases {
			u := base + c2.path
			n++
			id := "case-" + strconv.Itoa(n)
			hdr := map[string]string{"X-Case": id}
			for k, v := range c2.hdr {
				hdr[k] = v
			}
			code, body := send(t, c, c2.method, u, hdr)
			if code != c2.want {
				t.Errorf("%s %s: status %d (%q), want %d", c2.method, u, code, body, c2.want)
			}
			reached := log.has(id)
			if c2.want == 403 && reached {
				t.Errorf("%s %s: refused but reached the target", c2.method, u)
			}
			if c2.want == 403 && !strings.Contains(body, "artex action policy refused") {
				t.Errorf("%s %s: body %q does not explain the refusal", c2.method, u, body)
			}
		}
	}
}

func TestActionPolicyProtectedAndMonitor(t *testing.T) {
	var log upstreamLog
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		log.add(r.Method + " " + r.URL.Path)
	}))
	defer srv.Close()
	tr, _, proxyURL := startProxy(t)
	c := proxyClient(t, tr, proxyURL)

	tr.SetActionPolicy(policyFor(t, actionpolicy.ModeEnforce, `{"version":1,"protected":[{"cidr":"127.0.0.0/8","note":"our systems"}]}`))
	if code, _ := send(t, c, "GET", srv.URL+"/status", nil); code != 403 || log.has("GET /status") {
		t.Fatalf("protected host read: status %d, reached=%v", code, log.has("GET /status"))
	}

	tr.SetActionPolicy(policyFor(t, actionpolicy.ModeMonitor, `{"version":1}`))
	if code, _ := send(t, c, "DELETE", srv.URL+"/x", nil); code != 200 || !log.has("DELETE /x") {
		t.Fatalf("monitor mode must not refuse: status %d", code)
	}
}

// While enforcing, a host whose interception failed is not tunnelled
// unread: the passthrough fallback is off.
func TestActionPolicyDisablesPassthrough(t *testing.T) {
	tr, _, _ := startProxy(t)
	tr.pass.Store("example.test", time.Now().Add(time.Hour))
	tr.SetActionPolicy(policyFor(t, actionpolicy.ModeEnforce, `{"version":1}`))
	if _, still := tr.pass.Load("example.test"); still {
		t.Fatal("existing passthrough mark kept")
	}
	if !tr.actionEnforcing() {
		t.Fatal("not enforcing")
	}
}

// A WebSocket needs a WEBSOCKET grant. Inside TLS the upgrade is refused with
// 403; a plain ws:// upgrade in a CONNECT tunnel, which go-mitmproxy relays
// without Requestheaders, is closed before any message reaches the target.
func TestActionPolicyWebSocket(t *testing.T) {
	var log upstreamLog
	up := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := up.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer conn.Close()
		_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
		for {
			_, msg, err := conn.ReadMessage()
			if err != nil {
				return
			}
			log.add("MSG " + string(msg))
		}
	})
	plain := httptest.NewServer(handler)
	defer plain.Close()
	secure := httptest.NewTLSServer(handler)
	defer secure.Close()

	tr, _, proxyURL := startProxy(t)
	tr.SetActionPolicy(policyFor(t, actionpolicy.ModeEnforce, `{"version":1}`))
	pem, err := os.ReadFile(tr.CACertPath())
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(pem)
	pu, _ := url.Parse(proxyURL)
	d := websocket.Dialer{Proxy: http.ProxyURL(pu), TLSClientConfig: &tls.Config{RootCAs: pool}, HandshakeTimeout: 5 * time.Second}

	wss := "wss" + strings.TrimPrefix(localhostURL(secure.URL), "https") + "/socket"
	if conn, resp, err := d.Dial(wss, nil); err == nil {
		conn.Close()
		t.Fatal("wss upgrade without a grant succeeded")
	} else if resp == nil || resp.StatusCode != http.StatusForbidden {
		t.Fatalf("wss upgrade: err=%v resp=%v, want a 403", err, resp)
	}

	ws := "ws" + strings.TrimPrefix(localhostURL(plain.URL), "http") + "/socket"
	conn, _, err := d.Dial(ws, nil)
	if err == nil {
		_ = conn.WriteMessage(websocket.TextMessage, []byte("hello"))
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		if _, _, rerr := conn.ReadMessage(); rerr == nil {
			t.Error("plain ws tunnel stayed open")
		}
		conn.Close()
	}
	time.Sleep(300 * time.Millisecond)
	if log.has("MSG hello") {
		t.Fatal("a message reached the target through a refused websocket")
	}
}

// Inside a tunnel the bytes go to the CONNECT target, whatever Host says. A
// tunnel opened to a read-only host must not borrow the grant of another
// host by naming it in the Host header.
func TestActionPolicyChecksTunnelTargetNotJustHost(t *testing.T) {
	var log upstreamLog
	secure := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		log.add(r.Method + " " + r.Host + r.URL.Path)
	}))
	defer secure.Close()
	tr, _, proxyURL := startProxy(t)
	tr.SetActionPolicy(policyFor(t, actionpolicy.ModeEnforce, `{
	  "version": 1,
	  "read_only": [{"host": "localhost"}],
	  "grants": [{"id": "g", "task_id": "*", "host": "granted.example", "methods": ["POST"], "path_prefix": "/",
	    "expires_at": "2099-01-01T00:00:00Z", "approved_by": ["alex"], "reason": "r"}]
	}`))
	target := strings.TrimPrefix(localhostURL(secure.URL), "https://")

	pu, _ := url.Parse(proxyURL)
	raw, err := net.Dial("tcp", pu.Host)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	_, _ = io.WriteString(raw, "CONNECT "+target+" HTTP/1.1\r\nHost: "+target+"\r\n\r\n")
	br := bufio.NewReader(raw)
	if resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect}); err != nil || resp.StatusCode != 200 {
		t.Fatalf("CONNECT: %v %v", resp, err)
	}
	pem, _ := os.ReadFile(tr.CACertPath())
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(pem)
	tc := tls.Client(raw, &tls.Config{ServerName: "localhost", RootCAs: pool})
	_, _ = io.WriteString(tc, "POST /api/x HTTP/1.1\r\nHost: granted.example\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}")
	resp, err := http.ReadResponse(bufio.NewReader(tc), nil)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("POST to a read-only tunnel target with a granted Host: %d, want 403", resp.StatusCode)
	}
	time.Sleep(200 * time.Millisecond)
	if log.has("POST granted.example/api/x") {
		t.Fatal("the write reached the read-only tunnel target")
	}
}

const graphQLPolicy = `{
  "version": 1,
  "graphql": [{"host": "localhost", "path_prefix": "/graphql", "websocket": true}],
  "grants": [{"id": "g-mut", "task_id": "*", "host": "localhost", "methods": ["POST"],
    "path_prefix": "/graphql/admin", "expires_at": "2099-01-01T00:00:00Z",
    "approved_by": ["alex", "second"], "reason": "approved mutations"}]
}`

// A GraphQL read goes through on a POST with no grant; a mutation on the same
// endpoint does not, and never reaches the target.
func TestActionPolicyGraphQLOverHTTP(t *testing.T) {
	var log upstreamLog
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		log.add(r.Header.Get("X-Case"))
		_, _ = io.WriteString(w, "ok")
	})
	plain := httptest.NewServer(handler)
	defer plain.Close()
	secure := httptest.NewTLSServer(handler)
	defer secure.Close()

	tr, _, proxyURL := startProxy(t)
	tr.SetActionPolicy(policyFor(t, actionpolicy.ModeEnforce, graphQLPolicy))
	c := proxyClient(t, tr, proxyURL)

	post := func(base, path, ctype, body, id string) int {
		t.Helper()
		req, err := http.NewRequest("POST", base+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", ctype)
		req.Header.Set("X-Case", id)
		resp, err := c.Do(req)
		if err != nil {
			t.Fatalf("POST %s: %v", path, err)
		}
		defer resp.Body.Close()
		_, _ = io.ReadAll(resp.Body)
		return resp.StatusCode
	}

	n := 0
	for _, base := range []string{localhostURL(plain.URL), localhostURL(secure.URL)} {
		cases := []struct {
			name, path, ctype, body string
			want                    int
		}{
			{"query", "/graphql", "application/json", `{"query":"query Q { me { id } }"}`, 200},
			{"shorthand", "/graphql", "application/json", `{"query":"{ me { id } }"}`, 200},
			{"batch of reads", "/graphql", "application/json", `[{"query":"{a}"},{"query":"{b}"}]`, 200},
			{"raw document", "/graphql", "application/graphql", `query Q { me { id } }`, 200},
			{"mutation", "/graphql", "application/json", `{"query":"mutation M { del(id:1) }"}`, 403},
			{"batch with a mutation", "/graphql", "application/json", `[{"query":"{a}"},{"query":"mutation{b}"}]`, 403},
			{"persisted query", "/graphql", "application/json", `{"extensions":{"persistedQuery":{"sha256Hash":"ab"}}}`, 403},
			{"multipart upload", "/graphql", "multipart/form-data; boundary=x", "--x--", 403},
			{"mutation under a grant", "/graphql/admin", "application/json", `{"query":"mutation M { del(id:1) }"}`, 200},
			{"non-graphql path still needs a grant", "/api/users", "application/json", `{}`, 403},
		}
		for _, tc := range cases {
			n++
			id := "gql-" + strconv.Itoa(n)
			if got := post(base, tc.path, tc.ctype, tc.body, id); got != tc.want {
				t.Errorf("%s (%s): status %d, want %d", tc.name, base, got, tc.want)
			}
			if tc.want == 403 && log.has(id) {
				t.Errorf("%s (%s): refused but reached the target", tc.name, base)
			}
			if tc.want == 200 && !log.has(id) {
				t.Errorf("%s (%s): allowed but never reached the target", tc.name, base)
			}
		}
	}
}

// A chunked GraphQL body cannot be vouched for at the header phase, so it is
// refused rather than deferred.
func TestActionPolicyGraphQLChunkedBodyFailsClosed(t *testing.T) {
	var log upstreamLog
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		log.add("reached")
	}))
	defer srv.Close()
	tr, _, proxyURL := startProxy(t)
	tr.SetActionPolicy(policyFor(t, actionpolicy.ModeEnforce, graphQLPolicy))
	c := proxyClient(t, tr, proxyURL)

	// A nil-length body makes Go use chunked transfer encoding.
	req, err := http.NewRequest("POST", localhostURL(srv.URL)+"/graphql", io.NopCloser(strings.NewReader(`{"query":"{a}"}`)))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("chunked graphql body: %d, want 403", resp.StatusCode)
	}
	if log.has("reached") {
		t.Error("chunked graphql body reached the target")
	}
}

// On a graphql-ws endpoint the upgrade needs no grant, subscribe messages
// carrying reads flow, and a mutation message closes the connection before
// the target sees it.
func TestActionPolicyGraphQLWebSocket(t *testing.T) {
	var log upstreamLog
	up := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := up.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer conn.Close()
		log.add("upgraded")
		for {
			_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
			_, msg, err := conn.ReadMessage()
			if err != nil {
				return
			}
			log.add("MSG " + string(msg))
		}
	}))
	defer srv.Close()

	tr, _, proxyURL := startProxy(t)
	tr.SetActionPolicy(policyFor(t, actionpolicy.ModeEnforce, graphQLPolicy))
	pem, err := os.ReadFile(tr.CACertPath())
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(pem)
	pu, _ := url.Parse(proxyURL)
	d := websocket.Dialer{Proxy: http.ProxyURL(pu), TLSClientConfig: &tls.Config{RootCAs: pool}, HandshakeTimeout: 5 * time.Second}

	wss := "wss" + strings.TrimPrefix(localhostURL(srv.URL), "https") + "/graphql"
	conn, resp, err := d.Dial(wss, nil)
	if err != nil {
		t.Fatalf("graphql-ws upgrade refused: %v %v", err, resp)
	}
	defer conn.Close()

	readMsg := `{"id":"1","type":"subscribe","payload":{"query":"subscription S { e }"}}`
	if err := conn.WriteMessage(websocket.TextMessage, []byte(readMsg)); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the subscribe to reach the target", func() bool { return log.has("MSG " + readMsg) })

	mutMsg := `{"id":"2","type":"subscribe","payload":{"query":"mutation M { del(id:1) }"}}`
	_ = conn.WriteMessage(websocket.TextMessage, []byte(mutMsg))
	time.Sleep(400 * time.Millisecond)
	if log.has("MSG " + mutMsg) {
		t.Fatal("a graphql-ws mutation reached the target")
	}
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, _, err := conn.ReadMessage(); err == nil {
		t.Error("the socket stayed open after a refused mutation")
	}
}
