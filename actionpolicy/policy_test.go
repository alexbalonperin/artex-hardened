package actionpolicy

import (
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var now = time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)

const doc = `{
  "version": 1,
  "protected": [
    {"host": "supabase.com", "match": "suffix", "note": "Supabase control plane"},
    {"host": "trigger.dev", "match": "suffix", "note": "Trigger.dev"},
    {"host": "rollup-os.internal.example", "note": "our production"},
    {"cidr": "10.20.0.0/16", "note": "our VPC"}
  ],
  "read_only": [
    {"host": "abcdefgh.supabase.co", "note": "target's Supabase project"}
  ],
  "read_deny_paths": ["/delete", "/logout"],
  "grants": [
    {"id": "g-login", "task_id": "42", "host": "staging.target.example", "methods": ["POST"],
     "path_prefix": "/api/login", "expires_at": "2026-12-31T00:00:00Z",
     "approved_by": ["alex"], "reason": "test the login flow"},
    {"id": "g-del", "task_id": "42", "host": "staging.target.example", "methods": ["DELETE"],
     "path_prefix": "/api/tmp", "expires_at": "2026-12-31T00:00:00Z",
     "approved_by": ["alex", "yuta"], "reason": "clean up test records"},
    {"id": "g-old", "task_id": "*", "host": "old.target.example", "methods": ["POST"],
     "path_prefix": "/", "expires_at": "2026-12-01T00:00:00Z",
     "approved_by": ["alex"], "reason": "expired"}
  ]
}`

func mustParse(t *testing.T, s string) *Policy {
	t.Helper()
	p, err := Parse([]byte(s))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func req(task, host, method, rawURL string) Request {
	u, err := url.Parse(rawURL)
	if err != nil {
		panic(err)
	}
	return Request{TaskID: task, Host: host, Method: method, URL: u}
}

func TestDecide(t *testing.T) {
	p := mustParse(t, doc)
	cases := []struct {
		name  string
		r     Request
		allow bool
		want  string // substring of the reason
	}{
		{"read anywhere in scope", req("42", "staging.target.example", "GET", "/api/users"), true, "read"},
		{"head and options are reads", req("42", "x.target.example", "OPTIONS", "/"), true, "read"},
		{"protected suffix, even a read", req("42", "api.supabase.com", "GET", "/v1/projects"), false, "protected"},
		{"protected apex", req("42", "Trigger.Dev.", "GET", "/"), false, "protected"},
		{"protected cidr", req("42", "10.20.3.4:8443", "GET", "/"), false, "protected"},
		{"protected exact", req("42", "rollup-os.internal.example", "GET", "/"), false, "protected"},
		{"read-only tenant read", req("42", "abcdefgh.supabase.co", "GET", "/rest/v1/users"), true, "read"},
		{"read-only tenant write", req("42", "abcdefgh.supabase.co", "POST", "/rest/v1/users"), false, "read-only"},
		{"write without grant", req("42", "staging.target.example", "POST", "/api/users"), false, "no grant"},
		{"write under grant", req("42", "staging.target.example", "POST", "/api/login"), true, "granted"},
		{"grant covers sub-path", req("42", "staging.target.example", "POST", "/api/login/otp"), true, "granted"},
		{"grant is segment-bounded", req("42", "staging.target.example", "POST", "/api/loginx"), false, "no grant"},
		{"dot segments resolved first", req("42", "staging.target.example", "POST", "/api/login/../users"), false, "no grant"},
		{"encoded slash never granted", req("42", "staging.target.example", "POST", "/api/login%2F..%2Fusers"), false, "encoded"},
		{"grant is per task", req("7", "staging.target.example", "POST", "/api/login"), false, "no grant"},
		{"grant is per method", req("42", "staging.target.example", "PUT", "/api/login"), false, "no grant"},
		{"expired grant", req("42", "old.target.example", "POST", "/x"), false, "no grant"},
		{"delete under two-approver grant", req("42", "staging.target.example", "DELETE", "/api/tmp/1"), true, "granted"},
		{"delete elsewhere", req("42", "staging.target.example", "DELETE", "/api/users/1"), false, "no grant"},
		{"unknown method is destructive", req("42", "staging.target.example", "PROPPATCH", "/api/login"), false, "no grant"},
		{"state-changing GET path", req("42", "staging.target.example", "GET", "/admin/Delete?id=3"), false, "needs a grant"},
		{"query _method override", req("42", "staging.target.example", "POST", "/api/login?_method=DELETE"), false, "no grant"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			d := p.Decide(c.r, now)
			if d.Allow != c.allow || !strings.Contains(d.Reason, c.want) {
				t.Fatalf("got allow=%v reason=%q, want allow=%v reason containing %q", d.Allow, d.Reason, c.allow, c.want)
			}
		})
	}
}

func TestOverrideHeaderAndUpgrade(t *testing.T) {
	p := mustParse(t, doc)
	h := http.Header{}
	h.Set("X-HTTP-Method-Override", "DELETE")
	r := req("42", "staging.target.example", "POST", "/api/login")
	r.OverrideMethods = OverridesFrom(h)
	if d := p.Decide(r, now); d.Allow || d.Class != Destructive {
		t.Fatalf("POST+override DELETE under a POST-only grant: %+v", d)
	}
	ws := req("42", "staging.target.example", "GET", "/api/login")
	ws.Upgrade = true
	if d := p.Decide(ws, now); d.Allow || d.Class != Write {
		t.Fatalf("websocket upgrade without a WEBSOCKET grant: %+v", d)
	}
	up := http.Header{}
	up.Set("Upgrade", "WebSocket")
	up.Set("Connection", "keep-alive, Upgrade")
	if !IsWebSocketUpgrade(up) {
		t.Fatal("Connection token list not recognised")
	}
}

func TestParseRejects(t *testing.T) {
	bad := map[string]string{
		"wildcard host":       `{"version":1,"protected":[{"host":"*.example.com"}]}`,
		"tld suffix":          `{"version":1,"protected":[{"host":"com","match":"suffix"}]}`,
		"no expiry":           `{"version":1,"grants":[{"id":"a","task_id":"1","host":"h.example","methods":["POST"],"path_prefix":"/","approved_by":["a"],"reason":"r"}]}`,
		"no reason":           `{"version":1,"grants":[{"id":"a","task_id":"1","host":"h.example","methods":["POST"],"path_prefix":"/","expires_at":"2027-01-01T00:00:00Z","approved_by":["a"]}]}`,
		"one approver delete": `{"version":1,"grants":[{"id":"a","task_id":"1","host":"h.example","methods":["DELETE"],"path_prefix":"/","expires_at":"2027-01-01T00:00:00Z","approved_by":["a","A "],"reason":"r"}]}`,
		"grant wildcard":      `{"version":1,"grants":[{"id":"a","task_id":"1","host":"*.h.example","methods":["POST"],"path_prefix":"/","expires_at":"2027-01-01T00:00:00Z","approved_by":["a"],"reason":"r"}]}`,
		"grant on protected":  `{"version":1,"protected":[{"host":"supabase.com","match":"suffix"}],"grants":[{"id":"a","task_id":"1","host":"api.supabase.com","methods":["POST"],"path_prefix":"/","expires_at":"2027-01-01T00:00:00Z","approved_by":["a"],"reason":"r"}]}`,
		"read-only protected": `{"version":1,"protected":[{"host":"supabase.co","match":"suffix"}],"read_only":[{"host":"abc.supabase.co"}]}`,
		"unknown field":       `{"version":1,"grant":[]}`,
		"wrong version":       `{"version":2}`,
		"empty task":          `{"version":1,"grants":[{"id":"a","task_id":"","host":"h.example","methods":["POST"],"path_prefix":"/","expires_at":"2027-01-01T00:00:00Z","approved_by":["a"],"reason":"r"}]}`,
	}
	for name, s := range bad {
		if _, err := Parse([]byte(s)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestProtectedDenyRules(t *testing.T) {
	got := mustParse(t, doc).ProtectedDenyRules()
	want := []DenyEntry{
		{"domain_suffix", "supabase.com"}, {"domain_suffix", "trigger.dev"},
		{"exact_domain", "rollup-os.internal.example"}, {"cidr", "10.20.0.0/16"},
	}
	if len(got) != len(want) {
		t.Fatalf("got %v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("rule %d: got %v want %v", i, got[i], want[i])
		}
	}
}

func TestEnforcerModesAndFailClosed(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "policy.json")
	if err := os.WriteFile(file, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	e, err := New(ModeEnforce, file)
	if err != nil {
		t.Fatal(err)
	}
	e.now = func() time.Time { return now }
	if d := e.Decide(req("42", "staging.target.example", "GET", "/")); !d.Allow {
		t.Fatalf("read refused: %+v", d)
	}
	// Break the file: every request is refused, reads included.
	if err := os.WriteFile(file, []byte(`{"version":1,"protected":[{"host":"*"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	e.now = func() time.Time { return now.Add(2 * reloadEvery) }
	if d := e.Decide(req("42", "staging.target.example", "GET", "/")); d.Allow || !strings.Contains(d.Reason, "unusable") {
		t.Fatalf("broken policy allowed a request: %+v", d)
	}
	// Monitor mode logs the refusal but lets the request through.
	m := NewStatic(ModeMonitor, mustParse(t, doc))
	m.now = func() time.Time { return now }
	if d := m.Decide(req("42", "staging.target.example", "DELETE", "/x")); !d.Allow || !d.Monitor {
		t.Fatalf("monitor mode: %+v", d)
	}
	var off *Enforcer
	if !off.Decide(req("1", "a.example", "DELETE", "/")).Allow || off.Enforcing() {
		t.Fatal("nil enforcer must be off")
	}
}

func TestFromEnv(t *testing.T) {
	t.Setenv(EnvMode, "")
	t.Setenv(EnvFile, "")
	if e, err := FromEnv(); e != nil || err != nil {
		t.Fatalf("unset env: %v %v", e, err)
	}
	t.Setenv(EnvMode, "enforce")
	if _, err := FromEnv(); err == nil {
		t.Fatal("enforce without a file must fail")
	}
	t.Setenv(EnvFile, filepath.Join(t.TempDir(), "missing.json"))
	if _, err := FromEnv(); err == nil {
		t.Fatal("enforce with a missing file must fail at start")
	}
	t.Setenv(EnvMode, "sometimes")
	if _, err := FromEnv(); err == nil {
		t.Fatal("bad mode accepted")
	}
}

// The shipped example must stay a valid policy that does what it says.
func TestExampleFile(t *testing.T) {
	p, err := Load("../policy/action-policy.example.json")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		host, method, path string
		allow              bool
	}{
		{"api.supabase.com", "GET", "/v1/projects", false},
		{"cloud.trigger.dev", "GET", "/", false},
		{"REPLACE-project-ref.supabase.co", "GET", "/rest/v1/x", true},
		{"REPLACE-project-ref.supabase.co", "POST", "/rest/v1/x", false},
		{"webhook.site", "GET", "/abc", false},
		{"staging.target.example", "POST", "/api/auth/login", true},
		{"staging.target.example", "GET", "/api/users/delete", false},
	} {
		if d := p.Decide(req("42", c.host, c.method, c.path), now); d.Allow != c.allow {
			t.Errorf("%s %s%s: %+v", c.method, c.host, c.path, d)
		}
	}
}
