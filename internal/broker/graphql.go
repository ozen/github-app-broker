package broker

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/ozen/github-app-broker/internal/config"
)

// GraphQL requests all go to one URL, so the URL can't say which owner's token
// a request needs, and an installation token covers one owner. The body can:
// lookups name the owner, and changes name the repository, pull request or
// issue by its node ID, which GitHub resolves only for a token that can see
// it. A caller with grants for several owners gets the grant of the owner its
// request names.

const (
	// graphQLPath is GitHub's GraphQL endpoint on api.github.com.
	graphQLPath = "/graphql"
	// maxNodeLookups caps the node IDs looked up for one request.
	maxNodeLookups = 16
	// nodeLookupTimeout caps the lookups for one request.
	nodeLookupTimeout = 15 * time.Second
	// maxVariableDepth caps how deep the broker reads a request's variables.
	maxVariableDepth = 32
	// nodeCacheMaxAge is how long a node's owner is remembered. A
	// repository can move to another owner, keeping its node IDs.
	nodeCacheMaxAge = time.Hour
	// nodeCacheMaxEntries caps the remembered owners; the cache starts over
	// when it fills.
	nodeCacheMaxEntries = 4096
)

// isGraphQL reports whether a request is a GraphQL request: a POST to
// api.github.com/graphql. The path is compared decoded and whole, as
// iron-proxy's rule paths: [/graphql] compares it, so the two transforms
// agree on which requests the one with bodies decides.
func isGraphQL(hostName, method, target string) bool {
	if hostName != "api.github.com" || method != http.MethodPost {
		return false
	}
	escaped, ok := escapedPath(target)
	if !ok {
		return false
	}
	path, err := url.PathUnescape(escaped)
	return err == nil && path == graphQLPath
}

// graphQLGrant picks the grant for a GraphQL request from the owners its body
// names, directly or through node IDs, as pickGrant does. A failed lookup
// rejects the request, rather than guess.
func (b *Broker) graphQLGrant(ctx context.Context, c *caller, body []byte, ann map[string]string) (*grant, *Decision) {
	if len(c.grants) == 1 {
		return c.grants[0], nil
	}
	refs, ok := parseGraphQL(body)
	if !ok {
		ann["owner_from"] = "default"
		return c.defaultGrant, nil
	}
	owners := map[string]bool{}
	for owner := range refs.owners {
		if c.grantForOwner(owner) != nil {
			owners[owner] = true
		}
	}
	ids := refs.ids
	if len(ids) > maxNodeLookups {
		b.opts.Logger.Debug("a GraphQL request names more node IDs than the broker looks up",
			"caller", c.name, "ids", len(ids), "looked_up", maxNodeLookups)
		ids = ids[:maxNodeLookups]
	}
	if len(ids) > 0 {
		lookupCtx, cancel := context.WithTimeout(ctx, nodeLookupTimeout)
		defer cancel()
		named := slices.Sorted(maps.Keys(owners))
		for _, id := range ids {
			owner, err := b.nodeOwner(lookupCtx, c, id, named)
			if err != nil {
				b.opts.Logger.Error("could not look up a GraphQL node's owner", "caller", c.name, "error", err)
				d := reject(http.StatusBadGateway, "node_lookup_failed", ann,
					"github-app-broker: could not tell which owner this GraphQL request is for; see the broker's log")
				return nil, &d
			}
			if owner != "" && c.grantForOwner(owner) != nil {
				owners[owner] = true
			}
		}
	}
	return pickGrant(c, owners, ann)
}

// nodeOwner returns the lowercased login of the account that owns a node's
// repository, or "" for a node outside any repository or one none of the
// caller's tokens can see. It asks GitHub with the grants of the owners in
// named first, then the default grant, then the rest, and stops at the first
// token that can see the node. It fails only when the node wasn't found and
// a lookup failed, since that lookup might have found it.
func (b *Broker) nodeOwner(ctx context.Context, c *caller, id string, named []string) (string, error) {
	if owner, ok := b.nodes.get(id, b.opts.Now()); ok {
		return owner, nil
	}
	var order []*grant
	add := func(g *grant) {
		if g != nil && !slices.Contains(order, g) {
			order = append(order, g)
		}
	}
	for _, owner := range named {
		add(c.grantForOwner(owner))
	}
	add(c.defaultGrant)
	for _, g := range c.grants {
		add(g)
	}
	var lastErr error
	for _, g := range order {
		tok, err := b.token(ctx, g)
		if err != nil {
			lastErr = fmt.Errorf("getting a token for %s: %w", g.owner, err)
			continue
		}
		owner, found, err := b.gh.NodeOwner(ctx, tok.Value, id)
		if err != nil {
			lastErr = fmt.Errorf("with the token for %s: %w", g.owner, err)
			continue
		}
		if found {
			owner = strings.ToLower(owner)
			b.nodes.put(id, owner, b.opts.Now())
			return owner, nil
		}
	}
	return "", lastErr
}

// nodeCache remembers which account owns the repository of each node the
// broker looked up. Ownership is a fact about GitHub, not about a caller, so
// one cache serves every caller and outlives reloads.
type nodeCache struct {
	mu      sync.Mutex
	entries map[string]nodeEntry
}

type nodeEntry struct {
	owner string
	at    time.Time
}

func newNodeCache() *nodeCache {
	return &nodeCache{entries: map[string]nodeEntry{}}
}

func (n *nodeCache) get(id string, now time.Time) (string, bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	e, ok := n.entries[id]
	if !ok || now.Sub(e.at) > nodeCacheMaxAge {
		return "", false
	}
	return e.owner, true
}

func (n *nodeCache) put(id, owner string, now time.Time) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if len(n.entries) >= nodeCacheMaxEntries {
		clear(n.entries)
	}
	n.entries[id] = nodeEntry{owner: owner, at: now}
}

// graphQLRefs are the owners and node IDs a GraphQL request names.
type graphQLRefs struct {
	// owners are lowercased logins.
	owners map[string]bool
	// ids are node IDs, in the order they appear, without repeats.
	ids  []string
	seen map[string]bool
}

// parseGraphQL reads what a GraphQL request body, {"query": ..., "variables":
// ...}, names, both in its variables and in the string arguments written into
// the query:
//
//   - owner: arguments and fields name an owner, as in repository(owner:,
//     name:), and nameWithOwner: and repositoryNameWithOwner: name a
//     repository as OWNER/NAME.
//   - Arguments and input fields whose names end in "id" or "ids", such as
//     repositoryId, pullRequestId and assigneeIds, hold node IDs.
//   - query: and q: hold search queries, whose repo:OWNER/NAME, org:, user:
//     and owner: qualifiers name owners.
//
// A variable is read under its own name and under the name of each argument
// or input field the query passes it as, so $_0_owner names an owner in
// repository(owner: $_0_owner). A variable the request doesn't send takes
// the default its definition gives, as in ($owner: String = "my-org"). Text
// inside other strings, such as a comment's body, doesn't count. ok is false
// when the body isn't a JSON object with a string query.
func parseGraphQL(body []byte) (refs graphQLRefs, ok bool) {
	var req struct {
		Query     string          `json:"query"`
		Variables json.RawMessage `json:"variables"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		return graphQLRefs{}, false
	}
	refs = graphQLRefs{owners: map[string]bool{}, seen: map[string]bool{}}
	vars := req.Variables
	// Some clients send the variables as a string of JSON.
	var encoded string
	if json.Unmarshal(vars, &encoded) == nil {
		vars = json.RawMessage(encoded)
	}
	var sent map[string]any
	if json.Unmarshal(vars, &sent) != nil {
		sent = nil
	}
	// A query with an unterminated string has no tokens, so its variables
	// are read by their own names only.
	toks, _ := lexGraphQL(req.Query)
	q := readQuery(toks)
	refs.walkVariables(withDefaults(sent, q.defaults), q.passed)
	for _, a := range q.literals {
		refs.add(a.name, a.value)
	}
	return refs, true
}

// withDefaults returns the values of a request's variables: the ones it
// sends, and for the rest, the defaults their definitions give. A sent value
// overrides the default even when it is null. A variable defined with a
// default in several of the query's operations gets them all, as a list.
func withDefaults(sent map[string]any, defaults []gqlArg) map[string]any {
	vars := maps.Clone(sent)
	if vars == nil {
		vars = map[string]any{}
	}
	for _, d := range defaults {
		if _, ok := sent[d.name]; ok {
			continue
		}
		list, _ := vars[d.name].([]any)
		vars[d.name] = append(list, d.value)
	}
	return vars
}

// walkVariables reads a request's variables, each under its own name and
// under the names the query passes it as. It reads a variable once per kind
// of name, since names of one kind read it alike, so passing a variable
// many times costs no more than passing it once.
func (r *graphQLRefs) walkVariables(vars map[string]any, passed []gqlArg) {
	passedAs := map[string][]string{}
	for _, p := range passed {
		passedAs[p.value] = append(passedAs[p.value], p.name)
	}
	for _, name := range slices.Sorted(maps.Keys(vars)) {
		value := vars[name]
		r.walk(name, value, 1)
		// The walk under the variable's own name read the fields of any
		// object in it, under their own names. Another name can only read
		// its strings, and one of another kind reads none.
		read := map[valueKind]bool{kindOf(name): true, otherValue: true}
		for _, key := range passedAs[name] {
			if k := kindOf(key); !read[k] {
				read[k] = true
				r.walk(key, value, 1)
			}
		}
	}
}

// walk reads the strings in a request's variables, each under the name of
// the field or list that holds it. Map keys are read in order, so the same
// request always yields its node IDs in the same order.
func (r *graphQLRefs) walk(key string, v any, depth int) {
	if depth > maxVariableDepth {
		return
	}
	switch v := v.(type) {
	case map[string]any:
		for _, k := range slices.Sorted(maps.Keys(v)) {
			r.walk(k, v[k], depth+1)
		}
	case []any:
		for _, item := range v {
			r.walk(key, item, depth+1)
		}
	case string:
		r.add(key, v)
	}
}

// gqlArg is a named value written into a query.
type gqlArg struct {
	name string
	// value is a string's value, or a variable's name without the $.
	value string
}

// queryValues are the values written into a query.
type queryValues struct {
	// literals are the strings passed as arguments and input fields, each
	// with the argument's or field's name: NAME: "value".
	literals []gqlArg
	// passed are the variables passed as arguments and input fields, each
	// with the argument's or field's name: NAME: $var.
	passed []gqlArg
	// defaults are the strings variable definitions give as defaults, each
	// with the variable's name: ($var: Type = "value"). An object's fields
	// are among the literals, with their own names.
	defaults []gqlArg
}

// readQuery reads the values written into a query: strings and variables,
// and lists of those, NAME: ["value", $var, ...], passed as arguments and
// input fields, and the defaults of variable definitions.
func readQuery(toks []gqlToken) queryValues {
	var q queryValues
	colon := gqlToken{gqlPunct, ":"}
	dollar := gqlToken{gqlPunct, "$"}
	open := gqlToken{gqlPunct, "["}
	closing := gqlToken{gqlPunct, "]"}
	bang := gqlToken{gqlPunct, "!"}
	equals := gqlToken{gqlPunct, "="}
	// value reads the string or variable at toks[j], adding a string to
	// strs, and returns the index after it, or j when neither is there.
	value := func(strs *[]gqlArg, name string, j int) int {
		switch {
		case j < len(toks) && toks[j].kind == gqlString:
			*strs = append(*strs, gqlArg{name, toks[j].text})
			return j + 1
		case j+1 < len(toks) && toks[j] == dollar && toks[j+1].kind == gqlName:
			q.passed = append(q.passed, gqlArg{name, toks[j+1].text})
			return j + 2
		}
		return j
	}
	// values reads the string or variable at toks[j], or the list of them.
	values := func(strs *[]gqlArg, name string, j int) {
		if j >= len(toks) || toks[j] != open {
			value(strs, name, j)
			return
		}
		for j++; ; {
			next := value(strs, name, j)
			if next == j {
				return
			}
			j = next
		}
	}
	for i := 0; i+2 < len(toks); i++ {
		switch {
		case toks[i] == dollar && toks[i+1].kind == gqlName && toks[i+2] == colon:
			// A variable definition, $var: Type = default: elsewhere,
			// a variable is never followed by a colon.
			name := toks[i+1].text
			j := i + 3
			for j < len(toks) && (toks[j].kind == gqlName || toks[j] == open || toks[j] == closing || toks[j] == bang) {
				j++
			}
			if j < len(toks) && toks[j] == equals {
				values(&q.defaults, name, j+1)
			}
			// Go on from the type, so an object default's fields are
			// read as literals.
			i += 2
		case toks[i].kind == gqlName && toks[i+1] == colon:
			values(&q.literals, toks[i].text, i+2)
		}
	}
	return q
}

// valueKind is what a string names, by the name of the argument or field
// that holds it.
type valueKind int

const (
	otherValue valueKind = iota
	// ownerValue is an owner's login, as owner: holds.
	ownerValue
	// nameWithOwnerValue is OWNER/NAME, as nameWithOwner: and
	// repositoryNameWithOwner: hold.
	nameWithOwnerValue
	// searchValue is a search query, as query:, q: and searchQuery: hold.
	searchValue
	// nodeIDValue is a node ID, as names ending in "id" or "ids" hold.
	nodeIDValue
)

func kindOf(key string) valueKind {
	switch key = strings.ToLower(key); {
	case key == "owner":
		return ownerValue
	case key == "namewithowner" || key == "repositorynamewithowner":
		return nameWithOwnerValue
	case key == "query" || key == "q" || key == "searchquery":
		return searchValue
	case isIDKey(key):
		return nodeIDValue
	}
	return otherValue
}

func (r *graphQLRefs) add(key, value string) {
	switch kindOf(key) {
	case ownerValue:
		r.addOwner(value)
	case nameWithOwnerValue:
		owner, _, _ := strings.Cut(value, "/")
		r.addOwner(owner)
	case searchValue:
		for _, owner := range searchOwners(value) {
			r.addOwner(owner)
		}
	case nodeIDValue:
		if looksLikeNodeID(value) && !r.seen[value] {
			r.seen[value] = true
			r.ids = append(r.ids, value)
		}
	}
}

func (r *graphQLRefs) addOwner(owner string) {
	if config.ValidOwner(owner) {
		r.owners[strings.ToLower(owner)] = true
	}
}

// isIDKey reports whether a lowercased argument or field name holds node IDs.
// clientMutationId is any string the client chooses.
func isIDKey(key string) bool {
	return (strings.HasSuffix(key, "id") || strings.HasSuffix(key, "ids")) && key != "clientmutationid"
}

// looksLikeNodeID reports whether s could be a node ID: R_kgDO... in the
// current format, or base64 in the legacy one, which GitHub still returns
// for older objects. Git object IDs, which fields such as expectedHeadOid
// hold, are hex and aren't node IDs.
func looksLikeNodeID(s string) bool {
	if len(s) < 4 || len(s) > 128 {
		return false
	}
	hex := true
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= '0' && c <= '9', c >= 'a' && c <= 'f':
		case c >= 'A' && c <= 'Z', c >= 'g' && c <= 'z', c == '_', c == '-', c == '=', c == '+', c == '/':
			hex = false
		default:
			return false
		}
	}
	return !(hex && (len(s) == 40 || len(s) == 64))
}

// searchOwners returns the owners a search query's qualifiers name, unchecked.
// Excluded
// terms, such as -repo:OWNER/NAME, need no token, so they don't count.
func searchOwners(q string) []string {
	var owners []string
	for _, term := range strings.Fields(q) {
		if strings.HasPrefix(term, "-") {
			continue
		}
		name, value, ok := strings.Cut(term, ":")
		if !ok {
			continue
		}
		value = strings.Trim(value, `"`)
		switch strings.ToLower(name) {
		case "repo":
			value, _, _ = strings.Cut(value, "/")
		case "org", "user", "owner":
		default:
			continue
		}
		owners = append(owners, value)
	}
	return owners
}

type gqlKind int

const (
	gqlName gqlKind = iota
	gqlString
	gqlPunct
	gqlOther
)

type gqlToken struct {
	kind gqlKind
	// text is a name, a string's value or a punctuator.
	text string
}

// lexGraphQL splits a GraphQL document into tokens. It knows just enough of
// the syntax to tell names, strings and punctuators apart, and to skip
// comments. ok is false for an unterminated string.
func lexGraphQL(src string) (toks []gqlToken, ok bool) {
	for i := 0; i < len(src); {
		c := src[i]
		switch {
		case c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == ',':
			i++
		case strings.HasPrefix(src[i:], "\ufeff"):
			i += len("\ufeff")
		case c == '#':
			for i < len(src) && src[i] != '\n' && src[i] != '\r' {
				i++
			}
		case strings.HasPrefix(src[i:], `"""`):
			end := blockStringEnd(src, i+3)
			if end < 0 {
				return nil, false
			}
			toks = append(toks, gqlToken{gqlString, strings.ReplaceAll(src[i+3:end], `\"""`, `"""`)})
			i = end + 3
		case c == '"':
			j := i + 1
			for j < len(src) && src[j] != '"' {
				if src[j] == '\\' {
					j++
				}
				j++
			}
			if j >= len(src) {
				return nil, false
			}
			raw := src[i : j+1]
			// GraphQL's escapes are JSON's.
			var s string
			if json.Unmarshal([]byte(raw), &s) != nil {
				s = raw[1 : len(raw)-1]
			}
			toks = append(toks, gqlToken{gqlString, s})
			i = j + 1
		case isNameStart(c):
			j := i + 1
			for j < len(src) && (isNameStart(src[j]) || src[j] >= '0' && src[j] <= '9') {
				j++
			}
			toks = append(toks, gqlToken{gqlName, src[i:j]})
			i = j
		case c == '-' || c >= '0' && c <= '9':
			j := i + 1
			for j < len(src) && (isNameStart(src[j]) || src[j] >= '0' && src[j] <= '9' || src[j] == '.' || src[j] == '+' || src[j] == '-') {
				j++
			}
			toks = append(toks, gqlToken{gqlOther, src[i:j]})
			i = j
		case strings.HasPrefix(src[i:], "..."):
			toks = append(toks, gqlToken{gqlPunct, "..."})
			i += 3
		case strings.IndexByte("!$&():=@[]{}|", c) >= 0:
			toks = append(toks, gqlToken{gqlPunct, string(c)})
			i++
		default:
			toks = append(toks, gqlToken{gqlOther, string(c)})
			i++
		}
	}
	return toks, true
}

// blockStringEnd returns the index of the """ that ends a block string whose
// contents start at start, or -1. Inside a block string, only \""" is an
// escape.
func blockStringEnd(src string, start int) int {
	for i := start; ; {
		j := strings.Index(src[i:], `"""`)
		if j < 0 {
			return -1
		}
		end := i + j
		if end > 0 && src[end-1] == '\\' {
			i = end + 3
			continue
		}
		return end
	}
}

func isNameStart(c byte) bool {
	return c == '_' || c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z'
}
