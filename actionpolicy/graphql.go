package actionpolicy

import (
	"bytes"
	"encoding/json"
	"net/url"
	"strings"
)

// GraphQL endpoints send reads and writes through the same POST, so the HTTP
// method says nothing. On a configured endpoint the operation type decides:
// a document of queries and subscriptions is a read and needs no grant, a
// document containing a mutation is a write and does.
//
// The classifier never reports a read it is not sure of. An unparsed document,
// an unknown body format, a persisted-query hash whose document the proxy
// cannot see, or a body past GraphQLBodyMax all count as writes.

// GraphQLBodyMax is the largest request body the classifier reads. It is well
// under go-mitmproxy's 5 MiB streaming threshold, so a deferred request always
// reaches the body phase intact.
const GraphQLBodyMax = 512 << 10

// GraphQLEndpoint marks one host and path prefix as a GraphQL endpoint.
type GraphQLEndpoint struct {
	Host  string `json:"host,omitempty"`
	Match string `json:"match,omitempty"`
	CIDR  string `json:"cidr,omitempty"`
	// PathPrefix is matched on segment boundaries, as a grant's is.
	PathPrefix string `json:"path_prefix"`
	// WebSocket allows graphql-ws upgrades here without a WEBSOCKET grant.
	// Each operation message is then classified on its own, and a mutation
	// without a grant closes the connection.
	WebSocket bool   `json:"websocket,omitempty"`
	Note      string `json:"note,omitempty"`

	entry  HostEntry
	prefix string
}

func (g *GraphQLEndpoint) compile() error {
	g.entry = HostEntry{Host: g.Host, Match: g.Match, CIDR: g.CIDR}
	if err := g.entry.compile(); err != nil {
		return err
	}
	if !strings.HasPrefix(g.PathPrefix, "/") {
		return errPathPrefix
	}
	g.prefix = cleanPath(g.PathPrefix)
	return nil
}

// GraphQLAt returns the endpoint covering host and path, or nil.
func (p *Policy) GraphQLAt(host string, u *url.URL) *GraphQLEndpoint {
	if len(p.GraphQL) == 0 {
		return nil
	}
	h, err := canonicalHost(host)
	if err != nil {
		return nil
	}
	ip := parseAddr(h)
	reqPath, _ := requestPath(u)
	for i := range p.GraphQL {
		g := &p.GraphQL[i]
		if g.entry.matches(h, ip) && pathUnder(reqPath, g.prefix) {
			return g
		}
	}
	return nil
}

// ClassifyGraphQLHTTP classifies one GraphQL request over HTTP. recognised is
// false when the body is not a GraphQL document the classifier can read; the
// caller then treats the request as a write.
func ClassifyGraphQLHTTP(contentType string, body []byte, u *url.URL) (class Class, mutations []string, recognised bool) {
	if len(body) > GraphQLBodyMax {
		return Write, nil, false
	}
	docs, ok := graphqlDocuments(contentType, body, u)
	if !ok {
		return Write, nil, false
	}
	if len(docs) == 0 {
		// No document at all: a plain GET of the endpoint (a GraphiQL page or
		// a schema fetch), which is a read like any other.
		return Read, nil, true
	}
	for _, doc := range docs {
		muts, ok := graphqlScan(doc)
		if !ok {
			return Write, nil, false
		}
		mutations = append(mutations, muts...)
	}
	if len(mutations) > 0 {
		return Write, mutations, true
	}
	return Read, nil, true
}

func graphqlDocuments(contentType string, body []byte, u *url.URL) ([]string, bool) {
	ct := strings.ToLower(strings.TrimSpace(contentType))
	if i := strings.IndexByte(ct, ';'); i >= 0 {
		ct = strings.TrimSpace(ct[:i])
	}
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		// No body: the document, if any, travels in the query string.
		if u == nil {
			return nil, true
		}
		q := u.Query()
		if doc := strings.TrimSpace(q.Get("query")); doc != "" {
			return []string{doc}, true
		}
		// A persisted query names its document by hash; the proxy cannot see it.
		if q.Get("extensions") != "" || q.Get("id") != "" {
			return nil, false
		}
		return nil, true
	}
	switch ct {
	case "application/json", "application/graphql+json", "application/graphql-response+json":
		return graphqlDocsFromJSON(trimmed)
	case "application/graphql":
		return []string{string(trimmed)}, true
	default:
		// multipart uploads, form encoding, anything else: not read here.
		return nil, false
	}
}

func graphqlDocsFromJSON(body []byte) ([]string, bool) {
	type op struct {
		Query      string          `json:"query"`
		Extensions json.RawMessage `json:"extensions"`
	}
	collect := func(ops []op) ([]string, bool) {
		if len(ops) == 0 {
			return nil, false
		}
		docs := make([]string, 0, len(ops))
		for _, o := range ops {
			doc := strings.TrimSpace(o.Query)
			if doc == "" {
				// A persisted query, or a shape this classifier does not know.
				return nil, false
			}
			docs = append(docs, doc)
		}
		return docs, true
	}
	if body[0] == '[' {
		var ops []op
		if err := json.Unmarshal(body, &ops); err != nil {
			return nil, false
		}
		return collect(ops)
	}
	var one op
	if err := json.Unmarshal(body, &one); err != nil {
		return nil, false
	}
	return collect([]op{one})
}

// graphqlControlTypes are graphql-ws and subscriptions-transport-ws messages
// that carry no operation. They change nothing on the target.
var graphqlControlTypes = map[string]struct{}{
	"connection_init": {}, "connection_ack": {}, "connection_terminate": {},
	"connection_keep_alive": {}, "ka": {}, "ping": {}, "pong": {},
	"complete": {}, "stop": {}, "next": {}, "data": {}, "error": {},
}

// ClassifyGraphQLWSMessage classifies one client-to-server graphql-ws message.
// A message carrying an operation is classified by that operation; a control
// message is a read. recognised is false for anything else.
func ClassifyGraphQLWSMessage(msg []byte) (class Class, mutations []string, recognised bool) {
	if len(msg) > GraphQLBodyMax {
		return Write, nil, false
	}
	var env struct {
		Type    string `json:"type"`
		Payload struct {
			Query string `json:"query"`
		} `json:"payload"`
	}
	if err := json.Unmarshal(bytes.TrimSpace(msg), &env); err != nil {
		return Write, nil, false
	}
	t := strings.ToLower(strings.TrimSpace(env.Type))
	doc := strings.TrimSpace(env.Payload.Query)
	switch t {
	case "subscribe", "start":
		if doc == "" {
			return Write, nil, false
		}
		muts, ok := graphqlScan(doc)
		if !ok {
			return Write, nil, false
		}
		if len(muts) > 0 {
			return Write, muts, true
		}
		return Read, nil, true
	}
	if _, ok := graphqlControlTypes[t]; ok && doc == "" {
		return Read, nil, true
	}
	return Write, nil, false
}

func isNameStart(c byte) bool {
	return c == '_' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

func isNameChar(c byte) bool { return isNameStart(c) || (c >= '0' && c <= '9') }

// graphqlScan reports the mutation operations a document defines. It walks the
// document rather than matching text, so the word "mutation" inside a string,
// a comment, a field name or a fragment name is not one. ok is false for a
// document it cannot walk to the end, which the caller treats as a write.
//
// Only brace depth 0 holds operation definitions, so only a bare `mutation`
// token there is an operation keyword.
func graphqlScan(doc string) (mutations []string, ok bool) {
	if len(doc) > GraphQLBodyMax {
		return nil, false
	}
	depth, prev, sawDefinition := 0, "", false
	for i := 0; i < len(doc); {
		c := doc[i]
		switch {
		case c == '#':
			for i < len(doc) && doc[i] != '\n' {
				i++
			}
		case c == '"':
			n, ok := graphqlSkipString(doc[i:])
			if !ok {
				return nil, false
			}
			i += n
		case c == '{':
			depth++
			sawDefinition = true
			i++
		case c == '}':
			depth--
			if depth < 0 {
				return nil, false
			}
			i++
		case isNameStart(c):
			j := i
			for j < len(doc) && isNameChar(doc[j]) {
				j++
			}
			name := doc[i:j]
			if depth == 0 {
				// `fragment mutation on T` and `... on mutation` name a type or
				// fragment, never an operation.
				if name == "mutation" && prev != "fragment" && prev != "on" {
					sawDefinition = true
					mutations = append(mutations, graphqlOperationName(doc[j:]))
				}
				prev = name
			}
			i = j
		default:
			i++
		}
	}
	if depth != 0 || !sawDefinition {
		return nil, false
	}
	return mutations, true
}

// graphqlSkipString returns the length of the string literal at the start of s.
func graphqlSkipString(s string) (int, bool) {
	if strings.HasPrefix(s, `"""`) {
		if end := strings.Index(s[3:], `"""`); end >= 0 {
			return 3 + end + 3, true
		}
		return 0, false
	}
	for i := 1; i < len(s); {
		switch s[i] {
		case '\\':
			i += 2
		case '"':
			return i + 1, true
		case '\n', '\r':
			return 0, false
		default:
			i++
		}
	}
	return 0, false
}

// graphqlOperationName is the name following an operation keyword, or "" for
// an anonymous operation.
func graphqlOperationName(rest string) string {
	for i := 0; i < len(rest); {
		switch c := rest[i]; {
		case c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == ',':
			i++
		case c == '#':
			for i < len(rest) && rest[i] != '\n' {
				i++
			}
		case isNameStart(c):
			j := i
			for j < len(rest) && isNameChar(rest[j]) {
				j++
			}
			return rest[i:j]
		default:
			return ""
		}
	}
	return ""
}
