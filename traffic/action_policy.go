package traffic

import (
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strconv"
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
	// On a GraphQL endpoint the method says nothing: the operation type does.
	// A request whose body decides it is left for the body phase (Request),
	// where the body is available; anything else is settled here.
	switch t.graphQLPhase(e, ar, f.Request) {
	case graphQLDefer:
		return false
	case graphQLRead:
		ar.Method, ar.OverrideMethods, ar.Upgrade = http.MethodGet, nil, false
	case graphQLWrite:
		ar.Method, ar.OverrideMethods, ar.Upgrade = http.MethodPost, nil, false
	}
	d := t.decideWithDestination(e, ar, f)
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

// decideWithDestination decides ar, and again against the host the bytes
// really go to when a tunnel fixes it: inside a tunnel the Host header names
// whatever the client likes.
func (t *Traffic) decideWithDestination(e *actionpolicy.Enforcer, ar actionpolicy.Request, f *mproxy.Flow) actionpolicy.Decision {
	d := e.Decide(ar)
	if dest := flowDestination(f); d.Allow && dest != "" && !sameHost(dest, ar.Host) {
		at := ar
		at.Host = dest
		if dd := e.Decide(at); !dd.Allow {
			d = dd
			d.Reason = "tunnel target " + dest + ": " + dd.Reason
		}
	}
	return d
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
		if pol, perr := e.Policy(); perr == nil {
			if g := pol.GraphQLAt(ar.Host, ar.URL); g != nil && g.WebSocket {
				// Each operation on it is classified in refuseGraphQLMessage.
				return false
			}
		}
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
	closeFlowConns(f)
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

// graphQLDecision says how a request on a GraphQL endpoint is settled.
type graphQLDecision int

const (
	// graphQLNone: not a GraphQL endpoint, decide by method as usual.
	graphQLNone graphQLDecision = iota
	// graphQLRead: the operation is a query or a subscription.
	graphQLRead
	// graphQLWrite: it contains a mutation, or could not be read at all.
	graphQLWrite
	// graphQLDefer: the body decides and is not available yet (Requestheaders).
	graphQLDefer
)

// graphQLPhase classifies a request on a GraphQL endpoint. body is nil at the
// header phase; there a request whose body would decide is deferred to the
// body phase, unless its headers already rule the body out of reach.
func (t *Traffic) graphQLPhase(e *actionpolicy.Enforcer, ar actionpolicy.Request, req *mproxy.Request) graphQLDecision {
	pol, err := e.Policy()
	if err != nil {
		// An unusable policy refuses everything, GraphQL included.
		return graphQLNone
	}
	g := pol.GraphQLAt(ar.Host, ar.URL)
	if g == nil {
		return graphQLNone
	}
	if ar.Upgrade {
		if g.WebSocket {
			// The upgrade itself changes nothing; each operation message is
			// classified in refuseGraphQLMessage.
			return graphQLRead
		}
		return graphQLWrite
	}
	ctype := req.Header.Get("Content-Type")
	if req.Body == nil {
		// Header phase. Fail closed where the body will not reach the body
		// phase whole: an unknown length (chunked) or one past the cap.
		n, known := requestBodyLength(req)
		switch {
		case !known || n > actionpolicy.GraphQLBodyMax:
			return graphQLWrite
		case n == 0:
			// No body: the document, if any, is in the query string.
			return graphQLClass(actionpolicy.ClassifyGraphQLHTTP(ctype, nil, ar.URL))
		}
		return graphQLDefer
	}
	return graphQLClass(actionpolicy.ClassifyGraphQLHTTP(ctype, req.Body, ar.URL))
}

// requestBodyLength is the declared body length of req. known is false when
// the request does not declare one (chunked transfer), which the GraphQL
// classifier treats as a body it cannot vouch for.
func requestBodyLength(req *mproxy.Request) (int64, bool) {
	if v := strings.TrimSpace(req.Header.Get("Content-Length")); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n < 0 {
			return 0, false
		}
		return n, true
	}
	if raw := req.Raw(); raw != nil && raw.ContentLength >= 0 {
		return raw.ContentLength, true
	}
	return 0, false
}

func graphQLClass(class actionpolicy.Class, _ []string, recognised bool) graphQLDecision {
	if recognised && class == actionpolicy.Read {
		return graphQLRead
	}
	return graphQLWrite
}

// refuseGraphQLBody runs at the body phase, where a deferred GraphQL request
// can be classified by its document. Setting f.Response here still stops the
// request before it is forwarded.
func (t *Traffic) refuseGraphQLBody(f *mproxy.Flow) bool {
	e := t.actionEnforcer()
	if e == nil || f.Request == nil || f.Request.URL == nil || f.Request.Body == nil {
		return false
	}
	ar := actionRequest(t.flowTaskID(f), f.Request, false)
	pol, err := e.Policy()
	if err != nil {
		return false // already refused at the header phase
	}
	if pol.GraphQLAt(ar.Host, ar.URL) == nil {
		return false // settled at the header phase
	}
	class, mutations, recognised := actionpolicy.ClassifyGraphQLHTTP(f.Request.Header.Get("Content-Type"), f.Request.Body, ar.URL)
	ar.OverrideMethods, ar.Upgrade = nil, false
	if recognised && class == actionpolicy.Read {
		ar.Method = http.MethodGet
	} else {
		ar.Method = http.MethodPost
	}
	d := t.decideWithDestination(e, ar, f)
	if d.Allow {
		return false
	}
	what := "graphql mutation"
	if !recognised {
		what = "unreadable graphql document"
	}
	if len(mutations) > 0 {
		what += " " + strings.Join(mutations, ",")
	}
	slog.Warn("[action-policy] refused", "mode", e.Mode(), "task", ar.TaskID, "host", ar.Host,
		"path", f.Request.URL.EscapedPath(), "graphql", what, "reason", d.Reason)
	if !e.Enforcing() {
		return false
	}
	f.Response = &mproxy.Response{
		StatusCode: http.StatusForbidden,
		Header: http.Header{
			"Content-Type":          {"text/plain; charset=utf-8"},
			"X-Artex-Action-Policy": {"refused; class=" + d.Class.String()},
		},
		Body: []byte("artex action policy refused " + what + " on " + f.Request.URL.Host + f.Request.URL.EscapedPath() + ": " + d.Reason + "\n"),
	}
	return true
}

// refuseGraphQLMessage closes a graphql-ws connection whose client just sent a
// mutation it has no grant for. The hook runs before the message is relayed,
// so closing here means it never reaches the target. Reads and the protocol's
// own control messages pass.
func (t *Traffic) refuseGraphQLMessage(f *mproxy.Flow) {
	e := t.actionEnforcer()
	if e == nil || f == nil || f.Request == nil || f.WebSocket == nil {
		return
	}
	msg, ok := t.lastClientMessage(f)
	if !ok {
		return
	}
	ar := actionRequest(t.flowTaskID(f), f.Request, false)
	pol, err := e.Policy()
	if err != nil {
		return
	}
	g := pol.GraphQLAt(ar.Host, ar.URL)
	if g == nil || !g.WebSocket {
		// Not a GraphQL socket: the upgrade already needed a grant covering
		// everything that travels on it.
		return
	}
	class, mutations, recognised := actionpolicy.ClassifyGraphQLWSMessage(msg)
	if recognised && class == actionpolicy.Read {
		return
	}
	ar.Method, ar.OverrideMethods, ar.Upgrade = http.MethodPost, nil, false
	d := t.decideWithDestination(e, ar, f)
	if d.Allow {
		return
	}
	what := "graphql mutation"
	if !recognised {
		what = "unreadable graphql-ws message"
	}
	if len(mutations) > 0 {
		what += " " + strings.Join(mutations, ",")
	}
	slog.Warn("[action-policy] closing websocket", "mode", e.Mode(), "task", ar.TaskID,
		"host", ar.Host, "graphql", what, "reason", d.Reason)
	if !e.Enforcing() {
		return
	}
	closeFlowConns(f)
}

// lastClientMessage is the newest message the client sent on f.
func (t *Traffic) lastClientMessage(f *mproxy.Flow) ([]byte, bool) {
	unlock, ok := lockLib(f.WebSocket)
	if !ok {
		return nil, false
	}
	defer unlock()
	msgs := f.WebSocket.Messages
	for i := len(msgs) - 1; i >= 0; i-- {
		if m := msgs[i]; m != nil && m.FromClient {
			return append([]byte(nil), m.Content...), true
		}
	}
	return nil, false
}

// closeFlowConns drops both ends of f, so nothing more is relayed either way.
func closeFlowConns(f *mproxy.Flow) {
	cc := f.ConnContext
	if cc == nil {
		return
	}
	if cc.ServerConn != nil && cc.ServerConn.Conn != nil {
		_ = cc.ServerConn.Conn.Close()
	}
	if cc.ClientConn != nil && cc.ClientConn.Conn != nil {
		_ = cc.ClientConn.Conn.Close()
	}
}
