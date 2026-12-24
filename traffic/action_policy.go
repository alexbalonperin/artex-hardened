package traffic

import (
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strings"

	"github.com/Autumn-27/artex/actionpolicy"
	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
)

// SetActionPolicy installs the action policy the recording proxy applies to
// every decrypted request. While it enforces, no host is ever tunnelled
// without interception (see maybePassthrough), because a tunnel the proxy
// cannot read is a tunnel the policy cannot check.
func (t *Traffic) SetActionPolicy(e *actionpolicy.Enforcer) {
	if t == nil {
		return
	}
	t.actionPolicy.Store(e)
	if e.Enforcing() {
		t.pass.Range(func(k, _ any) bool { t.pass.Delete(k); return true })
	}
}

func (t *Traffic) actionEnforcer() *actionpolicy.Enforcer {
	if t == nil {
		return nil
	}
	return t.actionPolicy.Load()
}

func (t *Traffic) actionEnforcing() bool { return t.actionEnforcer().Enforcing() }

// flowTaskID is the task the flow's client connection is attributed to, or "".
func (t *Traffic) flowTaskID(f *mproxy.Flow) string {
	if f == nil || f.ConnContext == nil || f.ConnContext.ClientConn == nil {
		return ""
	}
	if r, ok := t.routes.Load(f.ConnContext.ClientConn.Id); ok {
		return r.(*upstreamRoute).taskID
	}
	return ""
}

func actionRequest(taskID string, req *mproxy.Request, upgrade bool) actionpolicy.Request {
	host := req.URL.Host
	if host == "" {
		host = req.Header.Get("Host")
	}
	return actionpolicy.Request{
		TaskID:          taskID,
		Host:            host,
		Method:          req.Method,
		URL:             req.URL,
		OverrideMethods: actionpolicy.OverridesFrom(req.Header),
		Upgrade:         upgrade || actionpolicy.IsWebSocketUpgrade(req.Header),
	}
}

// refuseAction answers f with 403 when the action policy refuses it, before
// any byte of the request goes upstream. It reports whether it refused.
func (t *Traffic) refuseAction(f *mproxy.Flow) bool {
	e := t.actionEnforcer()
	if e == nil || f.Request == nil || f.Request.URL == nil {
		return false
	}
	ar := actionRequest(t.flowTaskID(f), f.Request, false)
	d := e.Decide(ar)
	// Inside a tunnel the bytes go to the tunnel's target, whatever the Host
	// header names: the request must also be allowed there.
	if dest := flowDestination(f); d.Allow && dest != "" && !sameHost(dest, ar.Host) {
		at := ar
		at.Host = dest
		if dd := e.Decide(at); !dd.Allow {
			d = dd
			d.Reason = "tunnel target " + dest + ": " + dd.Reason
		}
	}
	if d.Allow {
		return false
	}
	body := "artex action policy refused " + f.Request.Method + " " + f.Request.URL.Host + f.Request.URL.EscapedPath() + ": " + d.Reason + "\n"
	f.Response = &mproxy.Response{
		StatusCode: http.StatusForbidden,
		Header: http.Header{
			"Content-Type":          {"text/plain; charset=utf-8"},
			"X-Artex-Action-Policy": {"refused; class=" + d.Class.String()},
		},
		Body: []byte(body),
	}
	return true
}

// refuseWebSocket closes a WebSocket the policy refuses. go-mitmproxy relays a
// plain ws:// upgrade inside a CONNECT tunnel without calling Requestheaders,
// so this hook is the first chance to check it. It runs before any message is
// relayed; closing both ends here means none ever is. Upgrades inside TLS were
// already checked in Requestheaders and never get here when refused.
func (t *Traffic) refuseWebSocket(f *mproxy.Flow) bool {
	e := t.actionEnforcer()
	if e == nil || f == nil || f.Request == nil {
		return false
	}
	req := f.Request
	d := actionpolicy.Decision{Class: actionpolicy.Write, Reason: "websocket with no target URL"}
	ar := actionpolicy.Request{Host: "?"}
	if req.URL != nil {
		ar = actionRequest(t.flowTaskID(f), req, true)
		if req.Method == http.MethodConnect {
			// The tunnel's CONNECT is all this path knows: no path, so only a
			// grant for every path ("/") can cover it.
			ar.Method, ar.URL = http.MethodGet, &url.URL{Host: req.URL.Host, Path: "/"}
		}
		d = e.Decide(ar)
	} else if !e.Enforcing() {
		d.Allow = true
	}
	if d.Allow {
		return false
	}
	slog.Warn("[action-policy] closing websocket", "host", ar.Host, "reason", d.Reason)
	if cc := f.ConnContext; cc != nil {
		if cc.ServerConn != nil && cc.ServerConn.Conn != nil {
			_ = cc.ServerConn.Conn.Close()
		}
		if cc.ClientConn != nil && cc.ClientConn.Conn != nil {
			_ = cc.ClientConn.Conn.Close()
		}
	}
	return true
}

// flowDestination is the host:port the request's bytes actually go to when
// that is fixed by the connection (an intercepted tunnel, or a plain-HTTP
// connection reused for the same host), or "" when the request is sent on a
// connection of its own to its URL host (otherUpstream).
func flowDestination(f *mproxy.Flow) string {
	cc := f.ConnContext
	if cc == nil || cc.ClientConn == nil || cc.ServerConn == nil || cc.ServerConn.Address == "" {
		return ""
	}
	if otherUpstream(f) {
		return ""
	}
	return cc.ServerConn.Address
}

func sameHost(a, b string) bool {
	host := func(s string) string {
		if h, _, err := net.SplitHostPort(s); err == nil {
			s = h
		}
		return strings.TrimSuffix(strings.ToLower(strings.Trim(s, "[]")), ".")
	}
	return host(a) == host(b)
}
