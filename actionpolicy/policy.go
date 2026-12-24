// Package actionpolicy decides which HTTP actions an agent may take on a host,
// on top of the egress allowlist that decides which hosts it may reach.
//
// The model is: reading is free, changing state needs a grant.
//
//   - protected hosts (your own systems, and the providers a target runs on,
//     such as Supabase or Trigger.dev control planes) get no traffic at all.
//     They are also exported as egress deny rules, so no connection is opened.
//   - read_only hosts (a target's own tenant on a provider, such as its
//     xxxx.supabase.co project) accept reads only; no grant can open writes.
//   - every other host the egress allowlist lets through accepts reads, and
//     writes only under a grant that names the task, the exact host, the
//     methods, a path prefix, an expiry, a reason and its approvers.
//     Destructive methods (DELETE, unknown methods) need two approvers.
//
// The policy is a JSON file the operator edits. Agents never write it.
package actionpolicy

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"path"
	"strings"
	"time"

	"golang.org/x/net/idna"
)

// Version is the only file format this package reads.
const Version = 1

// HostEntry names a host, a domain suffix, an IP or a CIDR.
type HostEntry struct {
	// Host is a host name or IP literal. Match says how a host name matches.
	Host string `json:"host,omitempty"`
	// Match is "exact" (default) or "suffix" (the name and every name under it).
	Match string `json:"match,omitempty"`
	// CIDR is an IP range. Set either Host or CIDR.
	CIDR string `json:"cidr,omitempty"`
	Note string `json:"note,omitempty"`

	host   string
	suffix bool
	ip     netip.Addr
	prefix netip.Prefix
}

// Grant opens state-changing methods on one exact host for one task.
type Grant struct {
	ID string `json:"id"`
	// TaskID is the task the grant applies to, or "*" for every task.
	TaskID string `json:"task_id"`
	// Host is one exact host name or IP literal. No wildcards.
	Host string `json:"host"`
	// Methods are the methods it opens, such as POST, PUT, PATCH, DELETE, or
	// WEBSOCKET for a WebSocket upgrade. GET may be listed to unlock a path
	// that read_deny_paths blocks.
	Methods []string `json:"methods"`
	// PathPrefix is matched on segment boundaries: /api/login matches
	// /api/login and /api/login/x, not /api/loginx. "/" matches every path.
	PathPrefix string    `json:"path_prefix"`
	ExpiresAt  time.Time `json:"expires_at"`
	ApprovedBy []string  `json:"approved_by"`
	Reason     string    `json:"reason"`

	host    string
	methods map[string]struct{}
	prefix  string
}

// Policy is a parsed, validated policy file.
type Policy struct {
	Version   int         `json:"version"`
	Protected []HostEntry `json:"protected"`
	ReadOnly  []HostEntry `json:"read_only"`
	// ReadDenyPaths are case-insensitive substrings of a path on which even a
	// read needs a grant, for applications that change state on GET
	// (for example "/delete", "/logout", "/reset").
	ReadDenyPaths []string `json:"read_deny_paths"`
	// GraphQL marks endpoints whose POST bodies are classified by operation
	// type instead of by HTTP method (graphql.go).
	GraphQL []GraphQLEndpoint `json:"graphql"`
	Grants  []Grant           `json:"grants"`
}

// Request is one HTTP action to decide.
type Request struct {
	TaskID string
	Host   string // host name or IP literal, with or without a port
	Method string
	// URL supplies the path and the _method query override. May be nil.
	URL *url.URL
	// OverrideMethods are the values of method-override headers.
	OverrideMethods []string
	// Upgrade is true for a WebSocket upgrade.
	Upgrade bool
}

// Decision is the outcome for one Request.
type Decision struct {
	Allow   bool
	Class   Class
	Reason  string
	GrantID string
	// Monitor is true when the policy would have refused the request but runs
	// in monitor mode, so Allow is true.
	Monitor bool
}

// Load reads and validates a policy file.
func Load(file string) (*Policy, error) {
	raw, err := os.ReadFile(file)
	if err != nil {
		return nil, fmt.Errorf("action policy: %w", err)
	}
	return Parse(raw)
}

// Parse validates a policy document. Any invalid entry fails the whole
// document: a policy is never applied half-read.
func Parse(raw []byte) (*Policy, error) {
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	var p Policy
	if err := dec.Decode(&p); err != nil {
		return nil, fmt.Errorf("action policy: %w", err)
	}
	if p.Version != Version {
		return nil, fmt.Errorf("action policy: version %d, want %d", p.Version, Version)
	}
	var errs []error
	for i := range p.Protected {
		if err := p.Protected[i].compile(); err != nil {
			errs = append(errs, fmt.Errorf("protected[%d]: %w", i, err))
		}
	}
	for i := range p.ReadOnly {
		if err := p.ReadOnly[i].compile(); err != nil {
			errs = append(errs, fmt.Errorf("read_only[%d]: %w", i, err))
		}
	}
	for i := range p.GraphQL {
		if err := p.GraphQL[i].compile(); err != nil {
			errs = append(errs, fmt.Errorf("graphql[%d]: %w", i, err))
		}
	}
	for i, s := range p.ReadDenyPaths {
		s = strings.ToLower(strings.TrimSpace(s))
		if s == "" {
			errs = append(errs, fmt.Errorf("read_deny_paths[%d]: empty", i))
		}
		p.ReadDenyPaths[i] = s
	}
	ids := map[string]bool{}
	for i := range p.Grants {
		g := &p.Grants[i]
		if err := g.compile(); err != nil {
			errs = append(errs, fmt.Errorf("grants[%d] (%s): %w", i, g.ID, err))
			continue
		}
		if ids[g.ID] {
			errs = append(errs, fmt.Errorf("grants[%d]: duplicate id %q", i, g.ID))
		}
		ids[g.ID] = true
	}
	if len(errs) == 0 {
		// A read-only or granted host inside a protected entry is a
		// contradiction the operator has to resolve; protected would win.
		for i, e := range p.ReadOnly {
			if p.protectedHost(e.host, e.ip) {
				errs = append(errs, fmt.Errorf("read_only[%d] %q is inside a protected entry", i, e.Host))
			}
		}
		for i, g := range p.Grants {
			ip, _ := netip.ParseAddr(g.host)
			if p.protectedHost(g.host, ip) {
				errs = append(errs, fmt.Errorf("grants[%d] host %q is protected", i, g.Host))
			}
		}
	}
	if len(errs) > 0 {
		return nil, fmt.Errorf("action policy: %w", errors.Join(errs...))
	}
	return &p, nil
}

func canonicalHost(h string) (string, error) {
	h = strings.TrimSpace(h)
	if hh, _, err := splitHostPort(h); err == nil {
		h = hh
	}
	h = strings.TrimPrefix(strings.TrimSuffix(h, "]"), "[")
	h = strings.TrimSuffix(strings.ToLower(h), ".")
	if h == "" {
		return "", errors.New("empty host")
	}
	if addr, err := netip.ParseAddr(h); err == nil {
		return addr.Unmap().String(), nil
	}
	a, err := idna.Lookup.ToASCII(h)
	if err != nil {
		return "", fmt.Errorf("host %q: %w", h, err)
	}
	return a, nil
}

// splitHostPort splits "host:port" and "[v6]:port"; a bare host is an error.
func splitHostPort(s string) (string, string, error) {
	u := url.URL{Host: s}
	if u.Port() == "" {
		return "", "", errors.New("no port")
	}
	return u.Hostname(), u.Port(), nil
}

func (e *HostEntry) compile() error {
	switch {
	case e.Host != "" && e.CIDR != "":
		return errors.New("set host or cidr, not both")
	case e.CIDR != "":
		pfx, err := netip.ParsePrefix(strings.TrimSpace(e.CIDR))
		if err != nil {
			return err
		}
		e.prefix = pfx.Masked()
		return nil
	case e.Host != "":
		if strings.ContainsAny(e.Host, "*/ ") {
			return fmt.Errorf("host %q: use match \"suffix\" instead of wildcards", e.Host)
		}
		h, err := canonicalHost(e.Host)
		if err != nil {
			return err
		}
		e.host = h
		if ip, err := netip.ParseAddr(h); err == nil {
			e.ip = ip
			if e.Match != "" && e.Match != "exact" {
				return errors.New("an IP entry matches exactly; use cidr for a range")
			}
			return nil
		}
		switch e.Match {
		case "", "exact":
		case "suffix":
			if !strings.Contains(h, ".") {
				return fmt.Errorf("suffix %q covers a whole top-level domain", h)
			}
			e.suffix = true
		default:
			return fmt.Errorf("match %q: want exact or suffix", e.Match)
		}
		return nil
	default:
		return errors.New("host or cidr required")
	}
}

func (e *HostEntry) matches(host string, ip netip.Addr) bool {
	switch {
	case e.prefix.IsValid():
		return ip.IsValid() && e.prefix.Contains(ip)
	case e.ip.IsValid():
		return ip.IsValid() && e.ip == ip
	case e.suffix:
		return host == e.host || strings.HasSuffix(host, "."+e.host)
	default:
		return host == e.host
	}
}

func (g *Grant) compile() error {
	if strings.TrimSpace(g.ID) == "" {
		return errors.New("id required")
	}
	if strings.TrimSpace(g.TaskID) == "" {
		return errors.New(`task_id required ("*" for every task)`)
	}
	if strings.ContainsAny(g.Host, "*/ ") || g.Host == "" {
		return fmt.Errorf("host %q: one exact host required", g.Host)
	}
	h, err := canonicalHost(g.Host)
	if err != nil {
		return err
	}
	g.host = h
	if len(g.Methods) == 0 {
		return errors.New("methods required")
	}
	g.methods = map[string]struct{}{}
	destructive := false
	for _, m := range g.Methods {
		m = strings.ToUpper(strings.TrimSpace(m))
		if m == "" {
			return errors.New("empty method")
		}
		if classOf(m) == Destructive {
			destructive = true
		}
		g.methods[m] = struct{}{}
	}
	if !strings.HasPrefix(g.PathPrefix, "/") {
		return errPathPrefix
	}
	g.prefix = cleanPath(g.PathPrefix)
	if g.ExpiresAt.IsZero() {
		return errors.New("expires_at required")
	}
	if strings.TrimSpace(g.Reason) == "" {
		return errors.New("reason required")
	}
	approvers := map[string]bool{}
	for _, a := range g.ApprovedBy {
		if a = strings.ToLower(strings.TrimSpace(a)); a != "" {
			approvers[a] = true
		}
	}
	if len(approvers) == 0 {
		return errors.New("approved_by required")
	}
	if destructive && len(approvers) < 2 {
		return errors.New("destructive methods need two different approvers")
	}
	return nil
}

func (g *Grant) covers(taskID, host, p string, methods []string, now time.Time) bool {
	if g.TaskID != "*" && g.TaskID != taskID {
		return false
	}
	if g.host != host || !now.Before(g.ExpiresAt) {
		return false
	}
	for _, m := range methods {
		if _, ok := g.methods[m]; !ok {
			return false
		}
	}
	return pathUnder(p, g.prefix)
}

// errPathPrefix is shared by grants and GraphQL endpoints.
var errPathPrefix = errors.New(`path_prefix must start with "/"`)

func cleanPath(p string) string { return path.Clean(p) }

// parseAddr is netip.ParseAddr for a host that may not be an IP at all.
func parseAddr(h string) netip.Addr {
	a, err := netip.ParseAddr(h)
	if err != nil {
		return netip.Addr{}
	}
	return a.Unmap()
}

func pathUnder(p, prefix string) bool {
	if prefix == "/" {
		return true
	}
	return p == prefix || strings.HasPrefix(p, prefix+"/")
}

func (p *Policy) protectedHost(host string, ip netip.Addr) bool {
	for i := range p.Protected {
		if p.Protected[i].matches(host, ip) {
			return true
		}
	}
	return false
}

func (p *Policy) readOnlyHost(host string, ip netip.Addr) bool {
	for i := range p.ReadOnly {
		if p.ReadOnly[i].matches(host, ip) {
			return true
		}
	}
	return false
}

// requestPath returns the cleaned, decoded path, and false when the raw path
// hides separators or dot segments in percent-encoding: such a path can mean
// something else to the server than to this check, so no grant covers it.
func requestPath(u *url.URL) (string, bool) {
	if u == nil {
		return "/", true
	}
	raw := strings.ToLower(u.EscapedPath())
	if strings.Contains(raw, "%2f") || strings.Contains(raw, "%2e") || strings.Contains(raw, "%5c") || strings.Contains(u.Path, `\`) {
		return path.Clean("/" + u.Path), false
	}
	return path.Clean("/" + u.Path), true
}

// Decide applies the policy to one request at time now.
func (p *Policy) Decide(r Request, now time.Time) Decision {
	host, err := canonicalHost(r.Host)
	if err != nil {
		return Decision{Class: Destructive, Reason: "unparseable host"}
	}
	ip, _ := netip.ParseAddr(host)
	methods, class := effectiveMethods(r)
	if p.protectedHost(host, ip) {
		return Decision{Class: class, Reason: "protected host: no traffic allowed"}
	}
	reqPath, clean := requestPath(r.URL)
	if class == Read {
		lp := strings.ToLower(reqPath)
		blocked := ""
		for _, s := range p.ReadDenyPaths {
			if strings.Contains(lp, s) {
				blocked = s
				break
			}
		}
		if blocked == "" {
			return Decision{Allow: true, Class: Read, Reason: "read"}
		}
		if p.readOnlyHost(host, ip) {
			return Decision{Class: Read, Reason: "read on a state-changing path of a read-only host"}
		}
		if g := p.findGrant(r.TaskID, host, reqPath, clean, methods, now); g != nil {
			return Decision{Allow: true, Class: Read, Reason: "granted", GrantID: g.ID}
		}
		return Decision{Class: Read, Reason: fmt.Sprintf("read on a path containing %q needs a grant", blocked)}
	}
	if p.readOnlyHost(host, ip) {
		return Decision{Class: class, Reason: "read-only host: " + strings.Join(methods, ",") + " never allowed"}
	}
	if g := p.findGrant(r.TaskID, host, reqPath, clean, methods, now); g != nil {
		return Decision{Allow: true, Class: class, Reason: "granted", GrantID: g.ID}
	}
	why := "no grant for " + strings.Join(methods, ",") + " " + reqPath
	if !clean {
		why += " (encoded separators or dot segments in the path)"
	}
	return Decision{Class: class, Reason: why}
}

func (p *Policy) findGrant(taskID, host, reqPath string, clean bool, methods []string, now time.Time) *Grant {
	if !clean {
		return nil
	}
	for i := range p.Grants {
		if p.Grants[i].covers(taskID, host, reqPath, methods, now) {
			return &p.Grants[i]
		}
	}
	return nil
}

// DenyEntry is a protected entry in the egress proxy's deny-rule vocabulary
// (sandbox.DenyRule kinds: exact_domain, domain_suffix, exact_ip, cidr).
type DenyEntry struct {
	Kind    string
	Pattern string
}

// ProtectedDenyRules exports the protected entries as egress deny rules, so the
// sandbox proxy refuses the connection before any byte reaches the host.
func (p *Policy) ProtectedDenyRules() []DenyEntry {
	out := make([]DenyEntry, 0, len(p.Protected))
	for _, e := range p.Protected {
		switch {
		case e.prefix.IsValid():
			out = append(out, DenyEntry{Kind: "cidr", Pattern: e.prefix.String()})
		case e.ip.IsValid():
			out = append(out, DenyEntry{Kind: "exact_ip", Pattern: e.ip.String()})
		case e.suffix:
			out = append(out, DenyEntry{Kind: "domain_suffix", Pattern: e.host})
		default:
			out = append(out, DenyEntry{Kind: "exact_domain", Pattern: e.host})
		}
	}
	return out
}
