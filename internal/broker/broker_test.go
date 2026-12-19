package broker

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ozen/github-app-broker/internal/config"
	"github.com/ozen/github-app-broker/internal/github"
)

const (
	dev1Addr   = "10.20.30.11:51000"
	otherAddr  = "10.20.30.99:51000"
	dev2Token  = "placeholder-for-dev2-0123456789"
	testConfig = `
listen: /run/github-app-broker/broker.sock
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
        repositories: [sidepulse, devtools]
        permissions: {contents: write, pull_requests: write}
  dev2:
    token_file: dev2.token
    default_owner: ozen-org
    grants:
      - app: agents
        owner: ozen
        repositories: [sidepulse]
        permissions: {contents: read}
      - app: agents
        owner: ozen-org
        repositories: [api]
        permissions: {contents: write}
`
)

// installations are the fake GitHub's installation IDs, by owner.
var installations = map[string]int64{"ozen": 42, "ozen-org": 77}

var (
	keyOnce sync.Once
	testKey *rsa.PrivateKey
)

func appKey() *rsa.PrivateKey {
	keyOnce.Do(func() {
		k, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			panic(err)
		}
		testKey = k
	})
	return testKey
}

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

type mintRequest struct {
	InstallationID string
	Repositories   []string          `json:"repositories"`
	Permissions    map[string]string `json:"permissions"`
}

// fakeGitHub is the part of GitHub's API the broker uses.
type fakeGitHub struct {
	srv   *httptest.Server
	clock *clock

	mu       sync.Mutex
	lookups  []string
	mints    []mintRequest
	revoked  []string
	failMint bool
	// onRevoke, if set, answers revocations: it returns the status code,
	// and may block.
	onRevoke func(token string) int
	attempts []string
	// beforeMint, if set, runs before a token is created, and may block.
	beforeMint func(mintRequest)
	// tokenOwners are the owners of the installations tokens were made for.
	tokenOwners map[string]string
	// nodes are the GraphQL nodes GitHub knows, by ID.
	nodes map[string]fakeNode
	// nodeLookups are the node IDs looked up, each with the owner of the
	// token that asked.
	nodeLookups []string
	failNodes   bool
}

// fakeNode is a GraphQL node: a repository, or something in one, or neither
// when repo is "".
type fakeNode struct {
	typename string
	// repo is the node's repository, OWNER/NAME.
	repo    string
	private bool
}

func (f *fakeGitHub) setBeforeMint(hook func(mintRequest)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.beforeMint = hook
}

func newFakeGitHub(t *testing.T, clk *clock) *fakeGitHub {
	t.Helper()
	f := &fakeGitHub{clock: clk, tokenOwners: map[string]string{}, nodes: map[string]fakeNode{}}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /repos/{owner}/{repo}/installation", func(w http.ResponseWriter, r *http.Request) {
		owner := r.PathValue("owner")
		f.mu.Lock()
		f.lookups = append(f.lookups, owner+"/"+r.PathValue("repo"))
		f.mu.Unlock()
		id, ok := installations[owner]
		if !ok {
			http.Error(w, `{"message":"Not Found"}`, http.StatusNotFound)
			return
		}
		fmt.Fprintf(w, `{"id":%d,"account":{"login":%q}}`, id, owner)
	})
	mux.HandleFunc("POST /app/installations/{id}/access_tokens", func(w http.ResponseWriter, r *http.Request) {
		req := mintRequest{InstallationID: r.PathValue("id")}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Error(err)
		}
		f.mu.Lock()
		hook := f.beforeMint
		f.mu.Unlock()
		if hook != nil {
			hook(req)
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		if f.failMint {
			http.Error(w, `{"message":"Server Error with internal details"}`, http.StatusInternalServerError)
			return
		}
		f.mints = append(f.mints, req)
		token := fmt.Sprintf("ghs_%d", len(f.mints))
		for owner, id := range installations {
			if fmt.Sprint(id) == req.InstallationID {
				f.tokenOwners[token] = owner
			}
		}
		w.WriteHeader(http.StatusCreated)
		fmt.Fprintf(w, `{"token":%q,"expires_at":%q}`, token, clk.Now().Add(time.Hour).Format(time.RFC3339))
	})
	// GraphQL node lookups, answered as GitHub does: a node in a private
	// repository resolves only for a token of the repository's owner.
	mux.HandleFunc("POST /graphql", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Variables struct {
				ID string `json:"id"`
			} `json:"variables"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Error(err)
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		tokenOwner := f.tokenOwners[strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")]
		f.nodeLookups = append(f.nodeLookups, req.Variables.ID+" as "+tokenOwner)
		if f.failNodes {
			http.Error(w, `{"message":"Server Error"}`, http.StatusBadGateway)
			return
		}
		node, ok := f.nodes[req.Variables.ID]
		owner, _, _ := strings.Cut(node.repo, "/")
		if !ok || node.private && owner != tokenOwner {
			fmt.Fprintf(w, `{"data":{"node":null},"errors":[{"type":"NOT_FOUND","path":["node"],"message":"Could not resolve to a node with the global id of '%s'."}]}`, req.Variables.ID)
			return
		}
		switch {
		case node.repo == "":
			fmt.Fprintf(w, `{"data":{"node":{"__typename":%q}}}`, node.typename)
		case node.typename == "Repository":
			fmt.Fprintf(w, `{"data":{"node":{"__typename":"Repository","owner":{"login":%q}}}}`, owner)
		default:
			fmt.Fprintf(w, `{"data":{"node":{"__typename":%q,"repository":{"owner":{"login":%q}}}}}`, node.typename, owner)
		}
	})
	mux.HandleFunc("DELETE /installation/token", func(w http.ResponseWriter, r *http.Request) {
		token := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		f.mu.Lock()
		f.attempts = append(f.attempts, token)
		hook := f.onRevoke
		f.mu.Unlock()
		status := http.StatusNoContent
		if hook != nil {
			status = hook(token)
		}
		if status == http.StatusNoContent {
			f.mu.Lock()
			f.revoked = append(f.revoked, token)
			f.mu.Unlock()
		}
		w.WriteHeader(status)
	})
	f.srv = httptest.NewTLSServer(mux)
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeGitHub) setFailMint(fail bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.failMint = fail
}

func (f *fakeGitHub) counts() (lookups, mints, revoked int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.lookups), len(f.mints), len(f.revoked)
}

func (f *fakeGitHub) revokedTokens() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Sorted(slices.Values(f.revoked))
}

func (f *fakeGitHub) setOnRevoke(hook func(token string) int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.onRevoke = hook
}

func (f *fakeGitHub) attemptCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.attempts)
}

// loadConfig writes the configuration and its files and parses it.
func loadConfig(t *testing.T, f *fakeGitHub, conf string) *config.Config {
	t.Helper()
	dir := t.TempDir()
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(appKey())})
	for name, content := range map[string]string{"app.pem": string(keyPEM), "dev2.token": dev2Token} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	cfg, err := config.Parse([]byte(fmt.Sprintf(conf, f.srv.URL)), dir)
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func newBroker(t *testing.T) (*Broker, *fakeGitHub, *clock) {
	t.Helper()
	clk := &clock{t: time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)}
	f := newFakeGitHub(t, clk)
	b := New(loadConfig(t, f, testConfig), Options{HTTPClient: f.srv.Client(), Now: clk.Now})
	return b, f, clk
}

// get is a GET over TLS for host, as iron-proxy passes on a request it
// intercepted.
func get(host, target, remoteAddr string, auth ...string) Request {
	return Request{Method: http.MethodGet, Host: host, URL: target, SNI: canonicalHost(host), RemoteAddr: remoteAddr, Authorization: auth}
}

func basic(token string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte("x-access-token:"+token))
}

func TestDecide(t *testing.T) {
	plaintext := get("api.github.com", "/repos/ozen/sidepulse", dev1Addr)
	plaintext.SNI = ""
	fronted := get("api.github.com", "/repos/ozen/sidepulse", dev1Addr)
	fronted.SNI = "github.com"
	connect := get("api.github.com:443", "", dev1Addr)
	connect.Method = http.MethodConnect

	cases := []struct {
		name       string
		req        Request
		action     Action
		auth       string
		status     int
		message    string
		annotation map[string]string
	}{
		{
			name:       "git push to a granted repository",
			req:        get("github.com", "/ozen/sidepulse.git/git-receive-pack", dev1Addr),
			action:     Inject,
			auth:       basic("ghs_1"),
			annotation: map[string]string{"caller": "dev1", "target": "ozen/sidepulse", "decision": "inject", "owner": "ozen", "token_expires_at": "2026-12-18T13:00:00Z"},
		},
		{
			name:   "API call, names in another case",
			req:    get("api.github.com", "https://api.github.com/repos/OZEN/DevTools/pulls", dev1Addr),
			action: Inject,
			auth:   "Bearer ghs_1",
		},
		{
			name:   "API call with an encoded prefix",
			req:    get("api.github.com", "/%72epos/ozen/infra", dev1Addr),
			action: Strip,
		},
		{
			name:   "GraphQL gets the only grant",
			req:    get("api.github.com", "/graphql", dev1Addr),
			action: Inject,
			auth:   "Bearer ghs_1",
		},
		{
			name:       "plain HTTP gets no token",
			req:        plaintext,
			action:     Strip,
			annotation: map[string]string{"decision": "strip", "reason": "not_tls"},
		},
		{
			name:       "TLS for another host gets no token",
			req:        fronted,
			action:     Strip,
			annotation: map[string]string{"reason": "not_tls"},
		},
		{
			name:       "CONNECT is left alone",
			req:        connect,
			action:     Ignore,
			annotation: map[string]string{"decision": "ignore"},
		},
		{
			name:       "repository outside the grant",
			req:        get("github.com", "/ozen/infra.git/info/refs", dev1Addr),
			action:     Strip,
			annotation: map[string]string{"caller": "dev1", "target": "ozen/infra", "decision": "strip", "reason": "not_granted"},
		},
		{
			name:   "public repository of another owner",
			req:    get("github.com", "/torvalds/linux.git/info/refs", dev1Addr),
			action: Strip,
		},
		{
			name:   "github.com page outside any repository",
			req:    get("github.com", "/settings/tokens", dev1Addr),
			action: Strip,
		},
		{
			name:   "ambiguous API path",
			req:    get("api.github.com", "//repos/ozen/sidepulse", dev1Addr),
			action: Strip,
		},
		{
			name:   "ambiguous path in an absolute URL",
			req:    get("api.github.com", "https://api.github.com//repos/ozen/sidepulse", dev1Addr),
			action: Strip,
		},
		{
			name:   "absolute URL with another scheme",
			req:    get("api.github.com", "ftp://api.github.com/graphql", dev1Addr),
			action: Strip,
		},
		{
			name:   "unparseable target",
			req:    get("api.github.com", "%zz", dev1Addr),
			action: Strip,
		},
		{
			name:       "not a GitHub host",
			req:        get("example.com", "/", otherAddr),
			action:     Ignore,
			annotation: map[string]string{"decision": "ignore"},
		},
		{
			name:       "unknown address",
			req:        get("github.com", "/ozen/sidepulse.git/info/refs", otherAddr),
			action:     Reject,
			status:     http.StatusForbidden,
			annotation: map[string]string{"decision": "reject", "reason": "unknown_caller"},
		},
		{
			name:   "placeholder as a Bearer token, from anywhere",
			req:    get("api.github.com", "/repos/ozen/sidepulse", otherAddr, "Bearer "+dev2Token),
			action: Inject,
			auth:   "Bearer ghs_2",
		},
		{
			name:   "placeholder as git's Basic password",
			req:    get("github.com", "/ozen-org/api.git/info/refs", otherAddr, basic(dev2Token)),
			action: Inject,
			auth:   basic("ghs_3"),
		},
		{
			name:   "GraphQL gets the default owner's grant",
			req:    get("api.github.com", "/graphql", otherAddr, "token "+dev2Token),
			action: Inject,
			auth:   "Bearer ghs_3",
		},
		{
			name:   "wrong placeholder",
			req:    get("api.github.com", "/graphql", otherAddr, "Bearer placeholder-for-dev2-0123456780"),
			action: Reject,
			status: http.StatusForbidden,
		},
		{
			name:       "matches two callers, without telling them their names",
			req:        get("api.github.com", "/graphql", dev1Addr, "Bearer "+dev2Token),
			action:     Reject,
			status:     http.StatusForbidden,
			message:    "github-app-broker: this request matches more than one caller",
			annotation: map[string]string{"reason": "ambiguous_caller", "callers": "dev1,dev2"},
		},
	}
	b, f, _ := newBroker(t)
	for _, tc := range cases {
		// The cases share one broker, so tokens are cached in order: ghs_1
		// for dev1, ghs_2 for dev2 in ozen, ghs_3 for dev2 in ozen-org.
		d := b.Decide(context.Background(), tc.req)
		if d.Action != tc.action || d.Authorization != tc.auth || d.Status != tc.status {
			t.Errorf("%s: decision = %+v, want action %v, auth %q, status %d", tc.name, d, tc.action, tc.auth, tc.status)
		}
		if tc.message != "" && d.Message != tc.message {
			t.Errorf("%s: message = %q, want %q", tc.name, d.Message, tc.message)
		}
		for k, v := range tc.annotation {
			if d.Annotations[k] != v {
				t.Errorf("%s: annotation %s = %q, want %q", tc.name, k, d.Annotations[k], v)
			}
		}
		for k, v := range d.Annotations {
			if strings.Contains(v, "ghs_") {
				t.Errorf("%s: annotation %s holds a token", tc.name, k)
			}
		}
	}
	lookups, mints, _ := f.counts()
	if lookups != 3 || mints != 3 {
		t.Errorf("lookups = %d, mints = %d; want 3 each, one per grant", lookups, mints)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	want := []mintRequest{
		{"42", []string{"sidepulse", "devtools"}, map[string]string{"contents": "write", "pull_requests": "write"}},
		{"42", []string{"sidepulse"}, map[string]string{"contents": "read"}},
		{"77", []string{"api"}, map[string]string{"contents": "write"}},
	}
	for i, m := range f.mints {
		if fmt.Sprint(m) != fmt.Sprint(want[i]) {
			t.Errorf("mint %d = %+v, want %+v", i, m, want[i])
		}
	}
}

func TestTokenRefresh(t *testing.T) {
	b, f, clk := newBroker(t)
	req := get("api.github.com", "/graphql", dev1Addr)

	if d := b.Decide(context.Background(), req); d.Authorization != "Bearer ghs_1" {
		t.Fatalf("first token = %q", d.Authorization)
	}
	clk.Advance(49 * time.Minute)
	if d := b.Decide(context.Background(), req); d.Authorization != "Bearer ghs_1" {
		t.Fatalf("with 11 minutes left, token = %q, want the cached one", d.Authorization)
	}
	clk.Advance(2 * time.Minute)
	if d := b.Decide(context.Background(), req); d.Authorization != "Bearer ghs_2" {
		t.Fatalf("with 9 minutes left, token = %q, want a new one", d.Authorization)
	}
	if lookups, _, _ := f.counts(); lookups != 1 {
		t.Errorf("lookups = %d, want the installation ID cached", lookups)
	}

	// When GitHub fails, the current token serves until its last minute.
	f.setFailMint(true)
	clk.Advance(55 * time.Minute)
	if d := b.Decide(context.Background(), req); d.Authorization != "Bearer ghs_2" {
		t.Fatalf("with GitHub failing and 5 minutes left, token = %q, want the current one", d.Authorization)
	}
	clk.Advance(5 * time.Minute)
	d := b.Decide(context.Background(), req)
	if d.Action != Reject || d.Status != http.StatusBadGateway || d.Annotations["reason"] != "token_unavailable" {
		t.Fatalf("with GitHub failing and the token expired, decision = %+v, want a 502", d)
	}
	if want := "github-app-broker: could not get a token for dev1 in ozen: GitHub answered 500; see the broker's log"; d.Message != want {
		t.Errorf("message = %q, want %q, without GitHub's own text", d.Message, want)
	}
}

func TestRetiringRevokesReplacedTokens(t *testing.T) {
	b, f, clk := newBroker(t)
	req := get("api.github.com", "/graphql", dev1Addr)
	b.Decide(context.Background(), req) // ghs_1
	clk.Advance(51 * time.Minute)
	b.Decide(context.Background(), req) // ghs_2 replaces ghs_1, which has 9 minutes left

	withoutDev1 := strings.Replace(testConfig, `  dev1:
    sources: [10.20.30.11]
    grants:
      - app: agents
        owner: ozen
        repositories: [sidepulse, devtools]
        permissions: {contents: write, pull_requests: write}
`, "", 1)
	_, retired := b.Next(loadConfig(t, f, withoutDev1))
	if n := retired.Revoke(context.Background()); n != 0 {
		t.Errorf("Revoke gave up on %d tokens", n)
	}
	if got := f.revokedTokens(); !slices.Equal(got, []string{"ghs_1", "ghs_2"}) {
		t.Errorf("revoked = %v, want the replaced token and the current one", got)
	}

	// A replaced token that has expired isn't revoked.
	b, f, clk = newBroker(t)
	b.Decide(context.Background(), req) // ghs_1
	clk.Advance(51 * time.Minute)
	b.Decide(context.Background(), req) // ghs_2
	clk.Advance(10 * time.Minute)       // ghs_1 has expired
	b.RetireAll().Revoke(context.Background())
	if got := f.revokedTokens(); !slices.Equal(got, []string{"ghs_2"}) {
		t.Errorf("revoked = %v, want only the current token", got)
	}
}

// twoTokens gives dev1 and dev2 a token each, ghs_1 and then ghs_2, a minute
// apart. RetireAll collects ghs_1 first.
func twoTokens(t *testing.T, b *Broker, clk *clock) {
	t.Helper()
	for _, req := range []Request{
		get("api.github.com", "/graphql", dev1Addr),
		get("api.github.com", "/graphql", otherAddr, "Bearer "+dev2Token),
	} {
		if d := b.Decide(context.Background(), req); d.Action != Inject {
			t.Fatalf("decision = %+v, want a token", d)
		}
		clk.Advance(time.Minute)
	}
}

func shortRetries(t *testing.T) {
	t.Helper()
	retryAfter(t, 5*time.Millisecond)
}

func retryAfter(t *testing.T, d time.Duration) {
	t.Helper()
	old := revokeRetryBase
	revokeRetryBase = d
	t.Cleanup(func() { revokeRetryBase = old })
}

// waitFor polls cond for up to 5 seconds. If it stays false, it calls
// unblock, so that blocked handlers can finish, and fails.
func waitFor(t *testing.T, cond func() bool, unblock func(), msg string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			unblock()
			t.Fatal(msg)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// retiredTokens builds a Retired for tokens that no grant holds, revoked
// through b's GitHub client and revocation slots.
func retiredTokens(b *Broker, clk *clock, slots chan struct{}, values ...string) *Retired {
	r := &Retired{gh: b.gh, logger: b.opts.Logger, now: clk.Now, slots: slots}
	for _, v := range values {
		cache := &tokenCache{token: github.Token{Value: v, ExpiresAt: clk.Now().Add(time.Hour)}}
		cache.retired.Store(true)
		r.caches = append(r.caches, cache)
	}
	return r
}

// TestFailingRevocationsDontStarveOthers fills every revocation slot with
// tokens GitHub keeps failing to revoke, then revokes another token.
func TestFailingRevocationsDontStarveOthers(t *testing.T) {
	retryAfter(t, 10*time.Second) // the failing tokens wait long between attempts
	b, f, clk := newBroker(t)
	f.setOnRevoke(func(token string) int {
		if strings.HasPrefix(token, "bad") {
			return http.StatusBadGateway
		}
		return http.StatusNoContent
	})
	var bad []string
	for i := range maxParallelRevocations {
		bad = append(bad, fmt.Sprintf("bad%d", i))
	}
	ctx, cancel := context.WithCancel(context.Background())
	failing := make(chan int)
	go func() { failing <- retiredTokens(b, clk, b.revokeSlots, bad...).Revoke(ctx) }()
	waitFor(t, func() bool { return f.attemptCount() >= maxParallelRevocations }, cancel, "the failing tokens weren't tried")

	quick, stop := context.WithTimeout(context.Background(), 2*time.Second)
	defer stop()
	if n := retiredTokens(b, clk, b.revokeSlots, "good").Revoke(quick); n != 0 {
		t.Errorf("the other token wasn't revoked while the failing ones waited to retry")
	}
	cancel()
	if n := <-failing; n != maxParallelRevocations {
		t.Errorf("gave up on %d failing tokens, want %d", n, maxParallelRevocations)
	}
}

// TestRevocationSlotsAreSharedAcrossReloads checks that the cap on
// revocations in flight holds across overlapping reloads.
func TestRevocationSlotsAreSharedAcrossReloads(t *testing.T) {
	b, f, clk := newBroker(t)
	next, _ := b.Next(loadConfig(t, f, testConfig))
	release := make(chan struct{})
	f.setOnRevoke(func(token string) int {
		if strings.HasPrefix(token, "slow") {
			<-release
		}
		return http.StatusNoContent
	})
	var slow []string
	for i := range maxParallelRevocations {
		slow = append(slow, fmt.Sprintf("slow%d", i))
	}
	first := make(chan int)
	go func() { first <- retiredTokens(b, clk, b.revokeSlots, slow...).Revoke(context.Background()) }()
	waitFor(t, func() bool { return f.attemptCount() == maxParallelRevocations }, func() { close(release) },
		"the first reload's revocations didn't start")

	second := make(chan int)
	go func() { second <- retiredTokens(next, clk, next.revokeSlots, "later").Revoke(context.Background()) }()
	time.Sleep(200 * time.Millisecond)
	if n := f.attemptCount(); n != maxParallelRevocations {
		close(release)
		t.Fatalf("%d revocations in flight, want the second reload's to wait for a slot", n)
	}
	close(release)
	if <-first != 0 || <-second != 0 {
		t.Errorf("some revocations failed")
	}
}

// TestRetiringDoesntWaitForTokenCreation removes two grants while a token
// for one of them is being created.
func TestRetiringDoesntWaitForTokenCreation(t *testing.T) {
	b, f, _ := newBroker(t)
	dev1 := get("api.github.com", "/graphql", dev1Addr)
	dev2 := get("api.github.com", "/graphql", otherAddr, "Bearer "+dev2Token)
	b.Decide(context.Background(), dev2) // ghs_1, dev2 in ozen-org

	entered, release := make(chan struct{}), make(chan struct{})
	f.setBeforeMint(func(req mintRequest) {
		if slices.Contains(req.Repositories, "devtools") { // dev1's grant
			close(entered)
			<-release
		}
	})
	creating := make(chan Decision)
	go func() { creating <- b.Decide(context.Background(), dev1) }() // ghs_2, once released
	<-entered

	onlyDev3 := `
listen: /run/github-app-broker/broker.sock
github:
  api_url: %s
apps:
  agents: {client_id: Iv23liExample, private_key_file: app.pem}
callers:
  dev3:
    sources: [10.20.30.13]
    grants:
      - {app: agents, owner: ozen, repositories: [infra], permissions: {contents: read}}
`
	cfg := loadConfig(t, f, onlyDev3)
	var retired *Retired
	nexted := make(chan struct{})
	go func() {
		_, retired = b.Next(cfg)
		close(nexted)
	}()
	select {
	case <-nexted:
	case <-time.After(2 * time.Second):
		close(release)
		t.Fatal("Next waited for a token being created")
	}
	if d := b.Decide(context.Background(), dev2); d.Action != Reject {
		t.Errorf("dev2's decision after its grant was removed = %+v, want a rejection", d)
	}

	// dev2's token is revoked while dev1's is still being created.
	revoking := make(chan int)
	go func() { revoking <- retired.Revoke(context.Background()) }()
	waitFor(t, func() bool { return slices.Contains(f.revokedTokens(), "ghs_1") }, func() { close(release) },
		"dev2's token waited for dev1's to be created")

	close(release)
	if d := <-creating; d.Action != Reject || d.Annotations["reason"] != "token_unavailable" {
		t.Errorf("decision for the token created during retirement = %+v, want a rejection", d)
	}
	if n := <-revoking; n != 0 {
		t.Errorf("Revoke gave up on %d tokens", n)
	}
	if got := f.revokedTokens(); !slices.Equal(got, []string{"ghs_1", "ghs_2"}) {
		t.Errorf("revoked = %v, want the token created during retirement too", got)
	}
}

// TestRevokeSkipsTokensThatExpireWhileWaiting checks that a token that
// expires while it waits for a revocation slot isn't sent to GitHub.
func TestRevokeSkipsTokensThatExpireWhileWaiting(t *testing.T) {
	b, f, clk := newBroker(t)
	release := make(chan struct{})
	f.setOnRevoke(func(token string) int {
		if strings.HasPrefix(token, "slow") {
			<-release
		}
		return http.StatusNoContent
	})
	var slow []string
	for i := range maxParallelRevocations {
		slow = append(slow, fmt.Sprintf("slow%d", i))
	}
	// The slow tokens are created later, so they expire after "soon".
	soon := retiredTokens(b, clk, b.revokeSlots, "soon")
	clk.Advance(30 * time.Minute)
	first := make(chan int)
	go func() { first <- retiredTokens(b, clk, b.revokeSlots, slow...).Revoke(context.Background()) }()
	waitFor(t, func() bool { return f.attemptCount() == maxParallelRevocations }, func() { close(release) },
		"the slow revocations didn't start")

	// "soon" reads the clock when it is collected, and again just before it
	// waits for a slot. Only after that second read does it expire.
	var reads atomic.Int32
	waiting := make(chan struct{})
	soon.now = func() time.Time {
		if reads.Add(1) == 2 {
			close(waiting)
		}
		return clk.Now()
	}
	second := make(chan int)
	go func() { second <- soon.Revoke(context.Background()) }()
	select {
	case <-waiting:
	case <-time.After(5 * time.Second):
		close(release)
		t.Fatal(`"soon" didn't get to wait for a slot`)
	}
	clk.Advance(31 * time.Minute)
	close(release)
	if <-first != 0 || <-second != 0 {
		t.Errorf("some revocations failed")
	}
	if n := f.attemptCount(); n != maxParallelRevocations {
		t.Errorf("%d revocations sent, want none for the expired token", n)
	}
}

func TestRevokeRunsInParallel(t *testing.T) {
	b, f, clk := newBroker(t)
	twoTokens(t, b, clk)
	release := make(chan struct{})
	f.setOnRevoke(func(token string) int {
		if token == "ghs_1" {
			<-release
		}
		return http.StatusNoContent
	})
	done := make(chan int)
	go func() { done <- b.RetireAll().Revoke(context.Background()) }()

	// ghs_2 is revoked while GitHub is still busy with ghs_1, which was
	// collected first.
	waitFor(t, func() bool { return slices.Contains(f.revokedTokens(), "ghs_2") }, func() { close(release) },
		"ghs_2 wasn't revoked while ghs_1's revocation hung")
	close(release)
	if n := <-done; n != 0 {
		t.Errorf("Revoke gave up on %d tokens", n)
	}
	if got := f.revokedTokens(); !slices.Equal(got, []string{"ghs_1", "ghs_2"}) {
		t.Errorf("revoked = %v", got)
	}
}

func TestRevokeRetries(t *testing.T) {
	shortRetries(t)
	b, f, clk := newBroker(t)
	twoTokens(t, b, clk)
	var mu sync.Mutex
	failures := 2
	f.setOnRevoke(func(token string) int {
		mu.Lock()
		defer mu.Unlock()
		if token == "ghs_1" && failures > 0 {
			failures--
			return http.StatusBadGateway
		}
		return http.StatusNoContent
	})
	if n := b.RetireAll().Revoke(context.Background()); n != 0 {
		t.Errorf("Revoke gave up on %d tokens", n)
	}
	if got, attempts := f.revokedTokens(), f.attemptCount(); !slices.Equal(got, []string{"ghs_1", "ghs_2"}) || attempts != 4 {
		t.Errorf("revoked = %v after %d attempts, want both after 4", got, attempts)
	}
}

func TestRevokeGivesUpWhenTheContextEnds(t *testing.T) {
	shortRetries(t)
	b, f, clk := newBroker(t)
	twoTokens(t, b, clk)
	f.setOnRevoke(func(token string) int {
		if token == "ghs_1" {
			return http.StatusInternalServerError
		}
		return http.StatusNoContent
	})
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if n := b.RetireAll().Revoke(ctx); n != 1 {
		t.Errorf("Revoke gave up on %d tokens, want 1", n)
	}
	if got := f.revokedTokens(); !slices.Equal(got, []string{"ghs_2"}) {
		t.Errorf("revoked = %v, want the token GitHub accepted revoking", got)
	}
}

func TestRevokeTreatsUnauthorizedAsDone(t *testing.T) {
	shortRetries(t)
	b, f, clk := newBroker(t)
	twoTokens(t, b, clk)
	f.setOnRevoke(func(string) int { return http.StatusUnauthorized })
	if n := b.RetireAll().Revoke(context.Background()); n != 0 {
		t.Errorf("Revoke gave up on %d tokens", n)
	}
	if attempts := f.attemptCount(); attempts != 2 {
		t.Errorf("attempts = %d, want one per token", attempts)
	}
}

func TestNextKeepsUnchangedGrantsAndRevokesTheRest(t *testing.T) {
	b, f, _ := newBroker(t)
	dev1 := get("api.github.com", "/graphql", dev1Addr)
	dev2 := get("api.github.com", "/graphql", otherAddr, "Bearer "+dev2Token)
	b.Decide(context.Background(), dev1) // ghs_1
	b.Decide(context.Background(), dev2) // ghs_2, dev2 in ozen-org

	// dev2 loses ozen-org; dev1 is unchanged.
	changed := strings.Replace(testConfig, `    default_owner: ozen-org
    grants:
      - app: agents
        owner: ozen
        repositories: [sidepulse]
        permissions: {contents: read}
      - app: agents
        owner: ozen-org
        repositories: [api]
        permissions: {contents: write}
`, `    grants:
      - app: agents
        owner: ozen
        repositories: [sidepulse]
        permissions: {contents: read}
`, 1)
	next, retired := b.Next(loadConfig(t, f, changed))

	// The old broker may still be finishing requests. The removed grant was
	// retired by Next, before any revocation: it creates no new token.
	d := b.Decide(context.Background(), dev2)
	if d.Action != Reject || !strings.Contains(d.Message, "configuration changed") {
		t.Errorf("old broker decision = %+v, want a rejection", d)
	}
	if _, mints, _ := f.counts(); mints != 2 {
		t.Errorf("mints = %d, want no new token for the removed grant", mints)
	}

	if n := retired.Revoke(context.Background()); n != 0 {
		t.Errorf("Revoke gave up on %d tokens", n)
	}
	if got := f.revokedTokens(); !slices.Equal(got, []string{"ghs_2"}) {
		t.Fatalf("revoked = %v, want only ozen-org's token", got)
	}
	if d := next.Decide(context.Background(), dev1); d.Authorization != "Bearer ghs_1" {
		t.Errorf("dev1 token after reload = %q, want the cached one", d.Authorization)
	}
	if d := next.Decide(context.Background(), dev2); d.Authorization != "Bearer ghs_3" {
		t.Errorf("dev2 GraphQL token after reload = %q, want a new token for its only grant", d.Authorization)
	}

	next.RetireAll().Revoke(context.Background())
	if _, _, revoked := f.counts(); revoked != 3 {
		t.Errorf("revoked %d tokens in all, want 3", revoked)
	}
}
