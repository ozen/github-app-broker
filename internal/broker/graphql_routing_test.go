package broker

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"
)

// graphQLConfig has callers with grants for two owners, and iron-proxy
// sending GraphQL bodies through a transform of their own.
const graphQLConfig = `
listen: /run/github-app-broker/broker.sock
graphql_bodies: true
github:
  api_url: %s
apps:
  agents:
    client_id: Iv23liExample
    private_key_file: app.pem
callers:
  dev1:
    sources: [10.20.30.11]
    grants:
      - app: agents
        owner: ozen
        repositories: [sidepulse]
        permissions: {contents: write}
  dev3:
    sources: [10.20.30.13]
    default_owner: ozen
    grants:
      - app: agents
        owner: ozen
        repositories: [sidepulse]
        permissions: {contents: write, pull_requests: write}
      - app: agents
        owner: ozen-org
        repositories: [api]
        permissions: {contents: write, pull_requests: write}
  dev4:
    sources: [10.20.30.14]
    grants:
      - app: agents
        owner: ozen
        repositories: [sidepulse]
        permissions: {contents: read}
      - app: agents
        owner: ozen-org
        repositories: [api]
        permissions: {contents: read}
`

const (
	dev3Addr = "10.20.30.13:51000"
	dev4Addr = "10.20.30.14:51000"
)

// graphQL is a GraphQL request with its body, as the transform with
// send_request_body passes it on.
func graphQL(remoteAddr, body string) Request {
	return Request{Method: http.MethodPost, Host: "api.github.com", URL: "/graphql", SNI: "api.github.com",
		RemoteAddr: remoteAddr, Body: []byte(body), ContentLength: int64(len(body))}
}

func newGraphQLBroker(t *testing.T) (*Broker, *fakeGitHub) {
	t.Helper()
	clk := &clock{t: time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)}
	f := newFakeGitHub(t, clk)
	f.nodes = map[string]fakeNode{
		"R_sidepulse":              {typename: "Repository", repo: "ozen/sidepulse", private: true},
		"MDEwOlJlcG9zaXRvcnkxMjM=": {typename: "Repository", repo: "ozen-org/api", private: true},
		"PR_api1":                  {typename: "PullRequest", repo: "ozen-org/api", private: true},
		"R_cli":                    {typename: "Repository", repo: "cli/cli"},
		"U_someone":                {typename: "User"},
	}
	return New(loadConfig(t, f, graphQLConfig), Options{HTTPClient: f.srv.Client(), Now: clk.Now}), f
}

// owner returns the owner whose token a decision adds.
func (f *fakeGitHub) owner(d Decision) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	if d.Action != Inject {
		return ""
	}
	return f.tokenOwners[strings.TrimPrefix(d.Authorization, "Bearer ")]
}

func (f *fakeGitHub) nodeLookupLog() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.nodeLookups)
}

func (f *fakeGitHub) setFailNodes(fail bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.failNodes = fail
}

func TestGraphQLRouting(t *testing.T) {
	b, f := newGraphQLBroker(t)
	ctx := context.Background()
	cases := []struct {
		name      string
		addr      string
		body      string
		owner     string // whose token the request gets
		ownerFrom string
		lookups   []string
	}{
		{
			name:      "gh pr view names the owner in the variables",
			addr:      dev3Addr,
			body:      `{"query":"query($owner: String!, $repo: String!) { repository(owner: $owner, name: $repo) { id } }","variables":{"owner":"Ozen-Org","repo":"api"}}`,
			owner:     "ozen-org",
			ownerFrom: "request",
		},
		{
			name:      "a variable names the owner whatever it is called",
			addr:      dev3Addr,
			body:      `{"query":"query($_0_owner:String! $_0_name:String!){ repository(owner:$_0_owner name:$_0_name){ id } }","variables":{"_0_owner":"ozen-org","_0_name":"api"}}`,
			owner:     "ozen-org",
			ownerFrom: "request",
		},
		{
			name:      "a query naming nothing gets the default grant",
			addr:      dev3Addr,
			body:      `{"query":"{ viewer { login } }"}`,
			owner:     "ozen",
			ownerFrom: "default",
		},
		{
			name:      "gh pr create names the repository by node ID",
			addr:      dev3Addr,
			body:      `{"query":"mutation($input: CreatePullRequestInput!) { createPullRequest(input: $input) { pullRequest { url } } }","variables":{"input":{"repositoryId":"MDEwOlJlcG9zaXRvcnkxMjM=","baseRefName":"main","headRefName":"x","title":"t"}}}`,
			owner:     "ozen-org",
			ownerFrom: "request",
			// The default grant's token can't see the private repository.
			lookups: []string{"MDEwOlJlcG9zaXRvcnkxMjM= as ozen", "MDEwOlJlcG9zaXRvcnkxMjM= as ozen-org"},
		},
		{
			name:      "a looked-up node is remembered",
			addr:      dev3Addr,
			body:      `{"query":"mutation { createIssue(input: {repositoryId: \"MDEwOlJlcG9zaXRvcnkxMjM=\", title: \"t\"}) { issue { url } } }"}`,
			owner:     "ozen-org",
			ownerFrom: "request",
		},
		{
			name:      "an owner named in the request is asked first",
			addr:      dev3Addr,
			body:      `{"query":"mutation($id: ID!) { mergePullRequest(input: {pullRequestId: $id}) { clientMutationId } }","variables":{"id":"PR_api1","owner":"ozen-org"}}`,
			owner:     "ozen-org",
			ownerFrom: "request",
			lookups:   []string{"PR_api1 as ozen-org"},
		},
		{
			name:      "a search names the owner in a qualifier",
			addr:      dev3Addr,
			body:      `{"query":"query($q: String!) { search(query: $q, type: ISSUE, first: 1) { issueCount } }","variables":{"q":"repo:ozen-org/api is:pr is:open"}}`,
			owner:     "ozen-org",
			ownerFrom: "request",
		},
		{
			name:      "owners without a grant don't count",
			addr:      dev3Addr,
			body:      `{"query":"query($id: ID!) { repository(owner: \"cli\", name: \"cli\") { id } node(id: $id) { id } }","variables":{"id":"R_cli"}}`,
			owner:     "ozen",
			ownerFrom: "default",
			lookups:   []string{"R_cli as ozen"},
		},
		{
			name:      "nodes outside repositories don't count",
			addr:      dev3Addr,
			body:      `{"query":"mutation($input: AddAssigneesToAssignableInput!) { addAssigneesToAssignable(input: $input) { clientMutationId } }","variables":{"input":{"assignableId":"PR_api1","assigneeIds":["U_someone"]}}}`,
			owner:     "ozen-org",
			ownerFrom: "request",
			lookups:   []string{"U_someone as ozen"},
		},
		{
			name:      "an ID no token can see isn't remembered",
			addr:      dev3Addr,
			body:      `{"query":"query { node(id: \"R_unknown\") { id } }"}`,
			owner:     "ozen",
			ownerFrom: "default",
			lookups:   []string{"R_unknown as ozen", "R_unknown as ozen-org"},
		},
		{
			name:      "and is looked up again",
			addr:      dev3Addr,
			body:      `{"query":"query { node(id: \"R_unknown\") { id } }"}`,
			owner:     "ozen",
			ownerFrom: "default",
			lookups:   []string{"R_unknown as ozen", "R_unknown as ozen-org"},
		},
		{
			name:      "a body that isn't a GraphQL request gets the default grant",
			addr:      dev3Addr,
			body:      `not json`,
			owner:     "ozen",
			ownerFrom: "default",
		},
		{
			name:  "a caller with one grant always gets it",
			addr:  dev1Addr,
			body:  `{"query":"query { node(id: \"PR_api1\") { id } }","variables":{"owner":"ozen-org"}}`,
			owner: "ozen",
		},
		{
			name:      "without a default owner, a named owner still counts",
			addr:      dev4Addr,
			body:      `{"query":"{ repository(owner: \"ozen\", name: \"sidepulse\") { id } }"}`,
			owner:     "ozen",
			ownerFrom: "request",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			before := len(f.nodeLookupLog())
			d := b.Decide(ctx, graphQL(tc.addr, tc.body))
			if got := f.owner(d); got != tc.owner {
				t.Errorf("decision = %+v for %s's token, want %s's", d, got, tc.owner)
			}
			if got := d.Annotations["owner_from"]; got != tc.ownerFrom {
				t.Errorf("owner_from = %q, want %q", got, tc.ownerFrom)
			}
			if got := d.Annotations["target"]; got != "graphql" {
				t.Errorf("target = %q, want graphql", got)
			}
			if got := f.nodeLookupLog()[before:]; !slices.Equal(got, tc.lookups) {
				t.Errorf("lookups = %q, want %q", got, tc.lookups)
			}
		})
	}
}

func TestGraphQLRoutingRefusals(t *testing.T) {
	b, f := newGraphQLBroker(t)
	ctx := context.Background()

	t.Run("a request naming two granted owners is rejected", func(t *testing.T) {
		d := b.Decide(ctx, graphQL(dev3Addr, `{"query":"query($id: ID!) { repository(owner: \"ozen\", name: \"sidepulse\") { id } node(id: $id) { id } }","variables":{"id":"PR_api1"}}`))
		if d.Action != Reject || d.Status != http.StatusBadRequest || d.Annotations["reason"] != "several_owners" ||
			!strings.Contains(d.Message, "several owners (ozen, ozen-org)") {
			t.Fatalf("decision = %+v", d)
		}
	})

	t.Run("without a default owner, a request naming none is stripped", func(t *testing.T) {
		d := b.Decide(ctx, graphQL(dev4Addr, `{"query":"{ viewer { login } }"}`))
		if d.Action != Strip || d.Annotations["reason"] != "not_granted" {
			t.Fatalf("decision = %+v", d)
		}
	})

	t.Run("a failed lookup rejects the request", func(t *testing.T) {
		f.setFailNodes(true)
		defer f.setFailNodes(false)
		d := b.Decide(ctx, graphQL(dev3Addr, `{"query":"query { node(id: \"R_sidepulse\") { id } }"}`))
		if d.Action != Reject || d.Status != http.StatusBadGateway || d.Annotations["reason"] != "node_lookup_failed" ||
			strings.Contains(d.Message, "Server Error") {
			t.Fatalf("decision = %+v", d)
		}
	})

	t.Run("a body iron-proxy cut off is rejected", func(t *testing.T) {
		req := graphQL(dev3Addr, `{"query":"{ viewer { login } }"`)
		req.ContentLength += 100
		d := b.Decide(ctx, req)
		if d.Action != Reject || d.Status != http.StatusRequestEntityTooLarge || d.Annotations["reason"] != "body_cut_off" {
			t.Fatalf("decision = %+v", d)
		}
	})

	t.Run("lookups stop at the cap", func(t *testing.T) {
		var ids []string
		for i := range maxNodeLookups + 4 {
			ids = append(ids, fmt.Sprintf(`"R_missing%02d"`, i))
		}
		before := len(f.nodeLookupLog())
		d := b.Decide(ctx, graphQL(dev3Addr, `{"query":"query($ids: [ID!]!) { nodes(ids: $ids) { id } }","variables":{"ids":[`+strings.Join(ids, ",")+`]}}`))
		if f.owner(d) != "ozen" {
			t.Errorf("decision = %+v, want the default grant", d)
		}
		// Each ID is asked of both grants.
		if got := len(f.nodeLookupLog()) - before; got != 2*maxNodeLookups {
			t.Errorf("lookups = %d, want %d", got, 2*maxNodeLookups)
		}
	})
}

func TestGraphQLWithoutBodies(t *testing.T) {
	b, _ := newGraphQLBroker(t)
	ctx := context.Background()

	// The copy of a GraphQL request from the transform without bodies is
	// left alone, whoever sent it and whatever it carries: the other
	// transform decides it.
	for _, addr := range []string{dev3Addr, otherAddr} {
		req := graphQL(addr, "")
		req.ContentLength = 42
		req.Authorization = []string{"Bearer ghs_from_the_other_transform"}
		if d := b.Decide(ctx, req); d.Action != Ignore || d.Annotations["reason"] != "graphql_elsewhere" {
			t.Errorf("from %s: decision = %+v, want it left alone", addr, d)
		}
	}
	// A GET isn't a GraphQL request, and is decided as before.
	if d := b.Decide(ctx, get("api.github.com", "/graphql", dev3Addr)); d.Action != Inject {
		t.Errorf("GET /graphql: decision = %+v, want the default grant's token", d)
	}

	// Without graphql_bodies, a GraphQL request without a body gets the
	// default grant, as before, and one with a body is still routed.
	b2, f2, _ := newBroker(t)
	req := graphQL("", "")
	req.Authorization = []string{"Bearer " + dev2Token}
	if d := b2.Decide(ctx, req); f2.owner(d) != "ozen-org" {
		t.Errorf("without a body: decision = %+v, want dev2's default grant", d)
	}
	req = graphQL("", `{"query":"query($owner: String!) { repositoryOwner(login: $owner) { id } }","variables":{"owner":"ozen"}}`)
	req.Authorization = []string{"Bearer " + dev2Token}
	if d := b2.Decide(ctx, req); f2.owner(d) != "ozen" {
		t.Errorf("with a body: decision = %+v, want the named owner's grant", d)
	}
}

func TestNodeCacheSurvivesReloads(t *testing.T) {
	b, f := newGraphQLBroker(t)
	ctx := context.Background()
	body := `{"query":"query { node(id: \"PR_api1\") { id } }"}`
	if d := b.Decide(ctx, graphQL(dev3Addr, body)); f.owner(d) != "ozen-org" {
		t.Fatalf("decision = %+v", d)
	}
	next, retired := b.Next(loadConfig(t, f, graphQLConfig))
	retired.Revoke(ctx)
	before := len(f.nodeLookupLog())
	if d := next.Decide(ctx, graphQL(dev3Addr, body)); f.owner(d) != "ozen-org" {
		t.Fatalf("after a reload: decision = %+v", d)
	}
	if got := len(f.nodeLookupLog()) - before; got != 0 {
		t.Errorf("lookups after a reload = %d, want 0", got)
	}
}

func TestRESTOwnerRouting(t *testing.T) {
	b, f := newGraphQLBroker(t)
	ctx := context.Background()
	cases := []struct {
		name      string
		addr      string
		target    string
		owner     string // whose token the request gets
		ownerFrom string
		action    Action
	}{
		{"gh search names the owner in a qualifier", dev3Addr, "/search/issues?q=repo%3AOzen-Org%2Fapi+type%3Apr", "ozen-org", "request", Inject},
		{"an organization's path names it", dev3Addr, "/orgs/Ozen-Org/repos", "ozen-org", "request", Inject},
		{"a user's path names them", dev3Addr, "/users/ozen/repos", "ozen", "request", Inject},
		{"a path naming no owner gets the default grant", dev3Addr, "/user", "ozen", "default", Inject},
		{"owners without a grant don't count", dev3Addr, "/orgs/cli/repos", "ozen", "default", Inject},
		{"excluded repositories don't count", dev3Addr, "/search/issues?q=-repo%3Aozen-org%2Fapi+is%3Apr", "ozen", "default", Inject},
		{"without a default owner, a named owner still counts", dev4Addr, "/orgs/ozen-org/repos", "ozen-org", "request", Inject},
		{"without a default owner, a path naming none is stripped", dev4Addr, "/user", "", "default", Strip},
		{"a caller with one grant always gets it", dev1Addr, "/orgs/ozen-org/repos", "ozen", "", Inject},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := b.Decide(ctx, get("api.github.com", tc.target, tc.addr))
			if d.Action != tc.action || f.owner(d) != tc.owner {
				t.Errorf("decision = %+v for %s's token, want %v with %s's", d, f.owner(d), tc.action, tc.owner)
			}
			if got := d.Annotations["owner_from"]; got != tc.ownerFrom {
				t.Errorf("owner_from = %q, want %q", got, tc.ownerFrom)
			}
		})
	}

	d := b.Decide(ctx, get("api.github.com", "/search/issues?q=repo%3Aozen%2Fsidepulse+repo%3Aozen-org%2Fapi", dev3Addr))
	if d.Action != Reject || d.Status != http.StatusBadRequest || !strings.Contains(d.Message, "several owners (ozen, ozen-org)") {
		t.Errorf("search naming two owners: decision = %+v, want 400", d)
	}
}
