package actionpolicy

import (
	"net/http"
	"sort"
	"strings"
)

// Class orders HTTP actions by how much harm they can do.
type Class int

const (
	// Read methods are free on any host the egress allowlist lets through.
	Read Class = iota
	// Write methods change state and need a grant.
	Write
	// Destructive methods need a grant with two approvers. Unknown methods
	// are destructive: a method this package does not know is not assumed safe.
	Destructive
)

func (c Class) String() string {
	switch c {
	case Read:
		return "read"
	case Write:
		return "write"
	default:
		return "destructive"
	}
}

// MethodWebSocket is the pseudo-method a grant lists to allow a WebSocket
// upgrade. A WebSocket carries arbitrary messages, so it counts as a write.
const MethodWebSocket = "WEBSOCKET"

// OverrideHeaders are the headers frameworks read to replace the request
// method (Rails, Laravel, Express method-override, ASP.NET, Google APIs).
var OverrideHeaders = []string{"X-HTTP-Method-Override", "X-HTTP-Method", "X-Method-Override"}

func classOf(m string) Class {
	switch m {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return Read
	case http.MethodPost, http.MethodPut, http.MethodPatch, MethodWebSocket:
		return Write
	default:
		// DELETE, TRACE, WebDAV (MOVE, COPY, MKCOL, PROPPATCH, LOCK...),
		// PURGE, and anything else.
		return Destructive
	}
}

// OverridesFrom collects method-override header values from h.
func OverridesFrom(h http.Header) []string {
	var out []string
	for _, name := range OverrideHeaders {
		for _, v := range h.Values(name) {
			for _, part := range strings.Split(v, ",") {
				if part = strings.TrimSpace(part); part != "" {
					out = append(out, part)
				}
			}
		}
	}
	return out
}

// effectiveMethods returns every method the server may act on for r: the
// request method, each override header, the _method query parameter, and
// WEBSOCKET for an upgrade. The class is the most harmful one among them.
func effectiveMethods(r Request) ([]string, Class) {
	set := map[string]struct{}{}
	add := func(m string) {
		if m = strings.ToUpper(strings.TrimSpace(m)); m != "" {
			set[m] = struct{}{}
		}
	}
	add(r.Method)
	if r.Method == "" {
		add("UNKNOWN")
	}
	for _, m := range r.OverrideMethods {
		add(m)
	}
	if r.URL != nil {
		for _, m := range r.URL.Query()["_method"] {
			add(m)
		}
	}
	if r.Upgrade {
		add(MethodWebSocket)
	}
	methods := make([]string, 0, len(set))
	class := Read
	for m := range set {
		methods = append(methods, m)
		if c := classOf(m); c > class {
			class = c
		}
	}
	sort.Strings(methods)
	// A read method next to a stronger override is not something the grant
	// needs to list: the grant has to cover the state-changing ones.
	if class > Read {
		kept := methods[:0]
		for _, m := range methods {
			if classOf(m) != Read {
				kept = append(kept, m)
			}
		}
		methods = kept
	}
	return methods, class
}

// IsWebSocketUpgrade reports whether h asks for a WebSocket upgrade.
func IsWebSocketUpgrade(h http.Header) bool {
	if !strings.EqualFold(strings.TrimSpace(h.Get("Upgrade")), "websocket") {
		return false
	}
	for _, v := range h.Values("Connection") {
		for _, part := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(part), "upgrade") {
				return true
			}
		}
	}
	return false
}
