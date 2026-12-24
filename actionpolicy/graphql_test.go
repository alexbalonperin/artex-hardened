package actionpolicy

import (
	"net/url"
	"strings"
	"testing"
)

func TestGraphQLScan(t *testing.T) {
	reads := []string{
		`{ user { id } }`,
		`query { user { id } }`,
		`query Me { me { id } }`,
		`subscription S { events { id } }`,
		`query Q($x: Int = 1) { f(x: $x) }`,
		`# mutation in a comment
		 query Q { f }`,
		`query Q { f(note: "mutation") }`,
		`query Q { f(note: """a mutation here""") }`,
		`fragment mutation on T { id } query Q { ...mutation }`,
		`query Q { mutation { id } }`,
		`query Q($i: In = {mutation: 1}) { f }`,
		`query Q { f(s: "he said \"mutation\"") }`,
	}
	for _, doc := range reads {
		muts, ok := graphqlScan(doc)
		if !ok || len(muts) > 0 {
			t.Errorf("read %q: mutations=%v ok=%v", doc, muts, ok)
		}
	}

	writes := map[string][]string{
		`mutation { deleteUser(id: 1) }`:                 {""},
		`mutation Del { deleteUser(id: 1) }`:             {"Del"},
		`query Q { f } mutation M { g }`:                 {"M"},
		`mutation A { a } mutation B { b }`:              {"A", "B"},
		"mutation\n\tDel\n{ x }":                         {"Del"},
		`mutation Del($id: ID!) { deleteUser(id: $id) }`: {"Del"},
		`# c
		 mutation Del { x }`: {"Del"},
	}
	for doc, want := range writes {
		muts, ok := graphqlScan(doc)
		if !ok {
			t.Errorf("write %q: not parsed", doc)
			continue
		}
		if strings.Join(muts, ",") != strings.Join(want, ",") {
			t.Errorf("write %q: mutations=%v want %v", doc, muts, want)
		}
	}

	// Anything the walker cannot finish is not a read.
	for _, doc := range []string{
		``, `   `, `query Q { f`, `query Q { f } }`, `query Q { f(s: "open) }`,
		`query Q { f(s: """unterminated) }`, `not a document`, `query Q`,
	} {
		if _, ok := graphqlScan(doc); ok {
			t.Errorf("unparsed %q was accepted", doc)
		}
	}
}

func TestClassifyGraphQLHTTP(t *testing.T) {
	u, _ := url.Parse("https://api.example/graphql")
	cases := []struct {
		name, ctype, body string
		class             Class
		recognised        bool
	}{
		{"json query", "application/json", `{"query":"query Q { me { id } }"}`, Read, true},
		{"json shorthand", "application/json", `{"query":"{ me { id } }"}`, Read, true},
		{"json mutation", "application/json", `{"query":"mutation M { del(id:1) }"}`, Write, true},
		{"json with variables", "application/json", `{"query":"query Q($a:Int){f(a:$a)}","variables":{"a":1},"operationName":"Q"}`, Read, true},
		{"batch all reads", "application/json", `[{"query":"{a}"},{"query":"query{b}"}]`, Read, true},
		{"batch one mutation", "application/json", `[{"query":"{a}"},{"query":"mutation{b}"}]`, Write, true},
		{"batch empty", "application/json", `[]`, Write, false},
		{"persisted query", "application/json", `{"extensions":{"persistedQuery":{"sha256Hash":"ab"}}}`, Write, false},
		{"raw graphql read", "application/graphql", `query Q { me { id } }`, Read, true},
		{"raw graphql mutation", "application/graphql", `mutation M { x }`, Write, true},
		{"charset suffix", "application/json; charset=utf-8", `{"query":"{a}"}`, Read, true},
		{"multipart upload", "multipart/form-data; boundary=x", `--x`, Write, false},
		{"form encoded", "application/x-www-form-urlencoded", `query=%7Ba%7D`, Write, false},
		{"not json", "application/json", `{"query":`, Write, false},
		{"unknown shape", "application/json", `{"q":"{a}"}`, Write, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			class, _, rec := ClassifyGraphQLHTTP(c.ctype, []byte(c.body), u)
			if class != c.class || rec != c.recognised {
				t.Fatalf("got class=%v recognised=%v, want class=%v recognised=%v", class, rec, c.class, c.recognised)
			}
		})
	}

	// The document can also travel in the query string.
	get := func(raw string) (Class, bool) {
		gu, err := url.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		c, _, r := ClassifyGraphQLHTTP("", nil, gu)
		return c, r
	}
	if c, r := get("https://api.example/graphql?query=%7Bme%7D"); c != Read || !r {
		t.Errorf("GET query param read: %v %v", c, r)
	}
	if c, r := get("https://api.example/graphql?query=mutation%20M%7Bx%7D"); c != Write || !r {
		t.Errorf("GET query param mutation must be a write: %v %v", c, r)
	}
	if c, r := get("https://api.example/graphql"); c != Read || !r {
		t.Errorf("plain GET of the endpoint: %v %v", c, r)
	}
	if c, r := get("https://api.example/graphql?extensions=%7B%7D"); c != Write || r {
		t.Errorf("GET persisted query must not be a read: %v %v", c, r)
	}

	// A body past the cap is never read.
	big := `{"query":"{` + strings.Repeat("a", GraphQLBodyMax) + `}"}`
	if c, _, r := ClassifyGraphQLHTTP("application/json", []byte(big), u); c != Write || r {
		t.Errorf("oversized body: %v %v", c, r)
	}
}

func TestClassifyGraphQLWSMessage(t *testing.T) {
	cases := []struct {
		name, msg  string
		class      Class
		recognised bool
	}{
		{"subscribe read", `{"id":"1","type":"subscribe","payload":{"query":"subscription S { e }"}}`, Read, true},
		{"subscribe query", `{"id":"1","type":"subscribe","payload":{"query":"query Q { a }"}}`, Read, true},
		{"subscribe mutation", `{"id":"1","type":"subscribe","payload":{"query":"mutation M { x }"}}`, Write, true},
		{"legacy start read", `{"id":"1","type":"start","payload":{"query":"{ a }"}}`, Read, true},
		{"legacy start mutation", `{"id":"1","type":"start","payload":{"query":"mutation { x }"}}`, Write, true},
		{"connection_init", `{"type":"connection_init","payload":{}}`, Read, true},
		{"ping", `{"type":"ping"}`, Read, true},
		{"complete", `{"id":"1","type":"complete"}`, Read, true},
		{"subscribe without document", `{"type":"subscribe","payload":{}}`, Write, false},
		{"unknown type", `{"type":"exec","payload":{"query":"{a}"}}`, Write, false},
		{"not json", `hello`, Write, false},
		{"control carrying a document", `{"type":"ping","payload":{"query":"mutation M { x }"}}`, Write, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			class, _, rec := ClassifyGraphQLWSMessage([]byte(c.msg))
			if class != c.class || rec != c.recognised {
				t.Fatalf("got class=%v recognised=%v, want class=%v recognised=%v", class, rec, c.class, c.recognised)
			}
		})
	}
}

func TestGraphQLAt(t *testing.T) {
	p := mustParse(t, `{
	  "version": 1,
	  "graphql": [
	    {"host": "api.target.example", "path_prefix": "/graphql"},
	    {"host": "gql.target.example", "match": "suffix", "path_prefix": "/v1/graphql", "websocket": true}
	  ]
	}`)
	at := func(host, rawPath string) *GraphQLEndpoint {
		u, _ := url.Parse("https://" + host + rawPath)
		return p.GraphQLAt(host, u)
	}
	if at("api.target.example", "/graphql") == nil {
		t.Error("exact host and path not matched")
	}
	if at("API.Target.Example:443", "/graphql/batch") == nil {
		t.Error("port and case should not matter, and sub-paths are covered")
	}
	if at("api.target.example", "/graphqlx") != nil {
		t.Error("path prefix must be segment-bounded")
	}
	if at("api.target.example", "/api") != nil {
		t.Error("another path matched")
	}
	if at("other.example", "/graphql") != nil {
		t.Error("another host matched")
	}
	g := at("eu.gql.target.example", "/v1/graphql")
	if g == nil || !g.WebSocket {
		t.Error("suffix host with websocket not matched")
	}
	if _, err := Parse([]byte(`{"version":1,"graphql":[{"host":"a.example","path_prefix":"graphql"}]}`)); err == nil {
		t.Error("path_prefix without a leading slash accepted")
	}
	if _, err := Parse([]byte(`{"version":1,"graphql":[{"host":"*.example","path_prefix":"/graphql"}]}`)); err == nil {
		t.Error("wildcard host accepted")
	}
}
