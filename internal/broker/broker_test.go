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
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ozen/github-app-broker/internal/config"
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
        installation_id: 77
        repositories: [api]
        permissions: {contents: write}
`
)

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
}

func newFakeGitHub(t *testing.T, clk *clock) *fakeGitHub {
	t.Helper()
	f := &fakeGitHub{clock: clk}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /repos/{owner}/{repo}/installation", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.lookups = append(f.lookups, r.PathValue("owner")+"/"+r.PathValue("repo"))
		f.mu.Unlock()
		if r.PathValue("owner") != "ozen" {
			http.Error(w, `{"message":"Not Found"}`, http.StatusNotFound)
			return
		}
		fmt.Fprint(w, `{"id":42}`)
	})
	mux.HandleFunc("POST /app/installations/{id}/access_tokens", func(w http.ResponseWriter, r *http.Request) {
		req := mintRequest{InstallationID: r.PathValue("id")}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Error(err)
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		if f.failMint {
			http.Error(w, `{"message":"Server Error"}`, http.StatusInternalServerError)
			return
		}
		f.mints = append(f.mints, req)
		w.WriteHeader(http.StatusCreated)
		fmt.Fprintf(w, `{"token":"ghs_%d","expires_at":%q}`, len(f.mints), clk.Now().Add(time.Hour).Format(time.RFC3339))
	})
	mux.HandleFunc("DELETE /installation/token", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.revoked = append(f.revoked, strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
		f.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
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

func basic(token string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte("x-access-token:"+token))
}

func TestDecide(t *testing.T) {
	cases := []struct {
		name       string
		req        Request
		action     Action
		auth       string
		status     int
		annotation map[string]string
	}{
		{
			name:       "git push to a granted repository",
			req:        Request{Host: "github.com", URL: "/ozen/sidepulse.git/git-receive-pack", RemoteAddr: dev1Addr},
			action:     Inject,
			auth:       basic("ghs_1"),
			annotation: map[string]string{"caller": "dev1", "target": "ozen/sidepulse", "decision": "inject", "owner": "ozen", "token_expires_at": "2026-12-18T13:00:00Z"},
		},
		{
			name:   "API call, names in another case",
			req:    Request{Host: "api.github.com", URL: "https://api.github.com/repos/OZEN/DevTools/pulls", RemoteAddr: dev1Addr},
			action: Inject,
			auth:   "Bearer ghs_1",
		},
		{
			name:   "GraphQL gets the only grant",
			req:    Request{Host: "api.github.com", URL: "/graphql", RemoteAddr: dev1Addr},
			action: Inject,
			auth:   "Bearer ghs_1",
		},
		{
			name:       "repository outside the grant",
			req:        Request{Host: "github.com", URL: "/ozen/infra.git/info/refs", RemoteAddr: dev1Addr},
			action:     Strip,
			annotation: map[string]string{"caller": "dev1", "target": "ozen/infra", "decision": "strip"},
		},
		{
			name:   "public repository of another owner",
			req:    Request{Host: "github.com", URL: "/torvalds/linux.git/info/refs", RemoteAddr: dev1Addr},
			action: Strip,
		},
		{
			name:   "github.com page outside any repository",
			req:    Request{Host: "github.com", URL: "/settings/tokens", RemoteAddr: dev1Addr},
			action: Strip,
		},
		{
			name:   "unparseable target",
			req:    Request{Host: "api.github.com", URL: "%zz", RemoteAddr: dev1Addr},
			action: Strip,
		},
		{
			name:       "not a GitHub host",
			req:        Request{Host: "example.com", URL: "/", RemoteAddr: otherAddr},
			action:     Ignore,
			annotation: map[string]string{"decision": "ignore"},
		},
		{
			name:       "unknown address",
			req:        Request{Host: "github.com", URL: "/ozen/sidepulse.git/info/refs", RemoteAddr: otherAddr},
			action:     Reject,
			status:     http.StatusForbidden,
			annotation: map[string]string{"decision": "reject", "reason": "unknown_caller"},
		},
		{
			name:   "placeholder as a Bearer token, from anywhere",
			req:    Request{Host: "api.github.com", URL: "/repos/ozen/sidepulse", RemoteAddr: otherAddr, Authorization: []string{"Bearer " + dev2Token}},
			action: Inject,
			auth:   "Bearer ghs_2",
		},
		{
			name:   "placeholder as git's Basic password",
			req:    Request{Host: "github.com", URL: "/ozen-org/api.git/info/refs", RemoteAddr: otherAddr, Authorization: []string{basic(dev2Token)}},
			action: Inject,
			auth:   basic("ghs_3"),
		},
		{
			name:   "GraphQL gets the default owner's grant",
			req:    Request{Host: "api.github.com", URL: "/graphql", RemoteAddr: otherAddr, Authorization: []string{"token " + dev2Token}},
			action: Inject,
			auth:   "Bearer ghs_3",
		},
		{
			name:   "wrong placeholder",
			req:    Request{Host: "api.github.com", URL: "/graphql", RemoteAddr: otherAddr, Authorization: []string{"Bearer placeholder-for-dev2-0123456780"}},
			action: Reject,
			status: http.StatusForbidden,
		},
		{
			name:       "matches two callers",
			req:        Request{Host: "api.github.com", URL: "/graphql", RemoteAddr: dev1Addr, Authorization: []string{"Bearer " + dev2Token}},
			action:     Reject,
			status:     http.StatusForbidden,
			annotation: map[string]string{"reason": "ambiguous_caller"},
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
	if lookups != 2 || mints != 3 {
		t.Errorf("lookups = %d, mints = %d; want 2 and 3 (ozen-org's installation ID is configured)", lookups, mints)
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
	req := Request{Host: "api.github.com", URL: "/graphql", RemoteAddr: dev1Addr}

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
	if !strings.Contains(d.Message, "500 Server Error") {
		t.Errorf("message = %q, want GitHub's error", d.Message)
	}
}

func TestNextKeepsUnchangedGrantsAndRevokesTheRest(t *testing.T) {
	b, f, _ := newBroker(t)
	dev1 := Request{Host: "api.github.com", URL: "/graphql", RemoteAddr: dev1Addr}
	dev2 := Request{Host: "api.github.com", URL: "/graphql", RemoteAddr: otherAddr, Authorization: []string{"Bearer " + dev2Token}}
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
        installation_id: 77
        repositories: [api]
        permissions: {contents: write}
`, `    grants:
      - app: agents
        owner: ozen
        repositories: [sidepulse]
        permissions: {contents: read}
`, 1)
	next, retire := b.Next(loadConfig(t, f, changed))
	retire(context.Background())

	if _, _, revoked := f.counts(); revoked != 1 || f.revoked[0] != "ghs_2" {
		t.Fatalf("revoked = %v, want only ozen-org's token", f.revoked)
	}
	if d := next.Decide(context.Background(), dev1); d.Authorization != "Bearer ghs_1" {
		t.Errorf("dev1 token after reload = %q, want the cached one", d.Authorization)
	}
	if d := next.Decide(context.Background(), dev2); d.Authorization != "Bearer ghs_3" {
		t.Errorf("dev2 GraphQL token after reload = %q, want a new token for its only grant", d.Authorization)
	}
	// The old broker may still be finishing requests; its retired grant
	// creates no new token.
	d := b.Decide(context.Background(), dev2)
	if d.Action != Reject || !strings.Contains(d.Message, "configuration changed") {
		t.Errorf("old broker decision = %+v, want a rejection", d)
	}

	next.RevokeAll(context.Background())
	if _, _, revoked := f.counts(); revoked != 3 {
		t.Errorf("revoked %d tokens in all, want 3", revoked)
	}
}
