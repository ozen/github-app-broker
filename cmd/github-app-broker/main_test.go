package main

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ozen/github-app-broker/internal/broker"
)

func shortTempDir(t *testing.T) string {
	t.Helper()
	// Unix socket paths are limited to about 100 bytes, which t.TempDir can
	// exceed on macOS.
	dir, err := os.MkdirTemp("", "gab")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	return dir
}

func TestListenUnixReplacesAStaleSocket(t *testing.T) {
	path := filepath.Join(shortTempDir(t), "broker.sock")
	stale, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	// Leave the socket file behind, as a crashed broker would.
	stale.(*net.UnixListener).SetUnlinkOnClose(false)
	stale.Close()

	l, err := listenUnix(path, 0o660)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o660 || info.Mode().Type() != os.ModeSocket {
		t.Errorf("socket mode = %v, want a socket with 0660", info.Mode())
	}
}

func TestListenUnixKeepsALiveSocket(t *testing.T) {
	path := filepath.Join(shortTempDir(t), "broker.sock")
	live, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer live.Close()

	if _, err := listenUnix(path, 0o660); err == nil || !strings.Contains(err.Error(), "another process is listening") {
		t.Fatalf("err = %v, want a refusal", err)
	}
	conn, err := net.Dial("unix", path)
	if err != nil {
		t.Fatalf("the live socket was replaced: %v", err)
	}
	conn.Close()
}

func TestListenUnixKeepsOtherFiles(t *testing.T) {
	path := filepath.Join(shortTempDir(t), "broker.sock")
	if err := os.WriteFile(path, []byte("not a socket"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := listenUnix(path, 0o660)
	if err == nil || !strings.Contains(err.Error(), "not a socket") {
		t.Fatalf("err = %v, want a refusal", err)
	}
	if data, _ := os.ReadFile(path); string(data) != "not a socket" {
		t.Errorf("the file was changed")
	}
}

const daemonConfig = `
listen: /run/github-app-broker/broker.sock
github: {api_url: %q}
apps:
  agents: {client_id: Iv23liExample, private_key_file: app.pem}
callers:
  dev1:
    sources: [10.20.30.11]
    grants:
      - {app: agents, owner: ozen, repositories: [sidepulse], permissions: {contents: write}}
`

const dev2Caller = `
  dev2:
    sources: [10.20.30.12]
    grants:
      - {app: agents, owner: ozen, repositories: [devtools], permissions: {contents: write}}
`

// testDaemon runs a daemon against a fake GitHub. revoke answers each
// revocation with a status code, and may block.
type testDaemon struct {
	*daemon
	write func(conf string)
	// mintHook, if set, runs before the nth token is created, and may block.
	mintHook func(n int)

	mu      sync.Mutex
	revoked []string
}

func newTestDaemon(t *testing.T, revoke func(token string) int) *testDaemon {
	t.Helper()
	td := &testDaemon{}
	minted := 0
	mux := http.NewServeMux()
	mux.HandleFunc("GET /repos/{owner}/{repo}/installation", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"id":42,"account":{"login":"ozen"}}`)
	})
	mux.HandleFunc("POST /app/installations/42/access_tokens", func(w http.ResponseWriter, r *http.Request) {
		td.mu.Lock()
		minted++
		n := minted
		hook := td.mintHook
		td.mu.Unlock()
		if hook != nil {
			hook(n)
		}
		w.WriteHeader(http.StatusCreated)
		fmt.Fprintf(w, `{"token":"ghs_%d","expires_at":%q}`, n, time.Now().Add(time.Hour).Format(time.RFC3339))
	})
	mux.HandleFunc("DELETE /installation/token", func(w http.ResponseWriter, r *http.Request) {
		token := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		status := revoke(token)
		if status == http.StatusNoContent {
			td.mu.Lock()
			td.revoked = append(td.revoked, token)
			td.mu.Unlock()
		}
		w.WriteHeader(status)
	})
	github := httptest.NewTLSServer(mux)
	t.Cleanup(github.Close)

	dir := t.TempDir()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	if err := os.WriteFile(filepath.Join(dir, "app.pem"), keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "config.yaml")
	td.write = func(conf string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(fmt.Sprintf(conf, github.URL)), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	td.write(daemonConfig + dev2Caller)
	td.daemon, err = newDaemon(path, broker.Options{HTTPClient: github.Client()})
	if err != nil {
		t.Fatal(err)
	}
	// dev1 gets ghs_1 and dev2 ghs_2.
	for _, addr := range []string{"10.20.30.11:1", "10.20.30.12:1"} {
		req := broker.Request{Method: "GET", Host: "api.github.com", URL: "/graphql", SNI: "api.github.com", RemoteAddr: addr}
		if dec := td.svc.Broker().Decide(context.Background(), req); dec.Action != broker.Inject {
			t.Fatalf("decision for %s = %+v, want a token", addr, dec)
		}
	}
	return td
}

func (td *testDaemon) revokedTokens() []string {
	td.mu.Lock()
	defer td.mu.Unlock()
	return slices.Sorted(slices.Values(td.revoked))
}

// TestCleanupWaitsForReloadRevocations removes a grant, then stops at once.
// GitHub is slow to revoke the removed grant's token, and stopping must wait
// for it.
func TestCleanupWaitsForReloadRevocations(t *testing.T) {
	td := newTestDaemon(t, func(token string) int {
		if token == "ghs_2" {
			time.Sleep(300 * time.Millisecond)
		}
		return http.StatusNoContent
	})
	td.write(daemonConfig) // dev2, and its token ghs_2, leave
	td.reload()
	td.cleanup()
	if got := td.revokedTokens(); !slices.Equal(got, []string{"ghs_1", "ghs_2"}) {
		t.Errorf("revoked = %v, want both tokens revoked before cleanup returns", got)
	}
}

// TestCleanupGivesUp checks that stopping doesn't hang while GitHub keeps
// failing, and still revokes what it can.
func TestCleanupGivesUp(t *testing.T) {
	td := newTestDaemon(t, func(token string) int {
		if token == "ghs_2" {
			return http.StatusBadGateway
		}
		return http.StatusNoContent
	})
	td.revokeTimeout = 200 * time.Millisecond
	start := time.Now()
	td.cleanup()
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Errorf("cleanup took %v, want it to give up after about %v", elapsed, td.revokeTimeout)
	}
	if got := td.revokedTokens(); !slices.Equal(got, []string{"ghs_1"}) {
		t.Errorf("revoked = %v, want the token GitHub accepted revoking", got)
	}
}

// TestCleanupDoesntWaitForATokenBeingCreated stops while a token is being
// created for a third caller, which may happen when the server fails.
func TestCleanupDoesntWaitForATokenBeingCreated(t *testing.T) {
	td := newTestDaemon(t, func(string) int { return http.StatusNoContent })
	td.write(daemonConfig + dev2Caller + `
  dev3:
    sources: [10.20.30.13]
    grants:
      - {app: agents, owner: ozen, repositories: [infra], permissions: {contents: read}}
`)
	td.reload()
	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	unblock := func() { once.Do(func() { close(release) }) }
	// Release the creation eventually, so that a broken cleanup fails the
	// test instead of hanging it.
	safety := time.AfterFunc(5*time.Second, unblock)
	defer safety.Stop()
	defer unblock()
	td.mu.Lock()
	td.mintHook = func(n int) {
		if n == 3 {
			close(entered)
			<-release
		}
	}
	td.mu.Unlock()
	creating := make(chan broker.Decision, 1)
	go func() {
		req := broker.Request{Method: "GET", Host: "api.github.com", URL: "/graphql", SNI: "api.github.com", RemoteAddr: "10.20.30.13:1"}
		creating <- td.svc.Broker().Decide(context.Background(), req)
	}()
	select {
	case <-entered:
	case d := <-creating:
		t.Fatalf("dev3's request was decided without creating a token: %+v", d)
	case <-time.After(5 * time.Second):
		t.Fatal("dev3's token creation didn't start")
	}

	td.revokeTimeout = 200 * time.Millisecond
	td.revokeGrace = 200 * time.Millisecond
	start := time.Now()
	td.cleanup()
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Errorf("cleanup took %v, waiting for the token being created", elapsed)
	}
	if got := td.revokedTokens(); !slices.Equal(got, []string{"ghs_1", "ghs_2"}) {
		t.Errorf("revoked = %v, want the other callers' tokens", got)
	}
	unblock()
	if d := <-creating; d.Action != broker.Reject {
		t.Errorf("decision for the token created while stopping = %+v, want a rejection", d)
	}
}

func TestListenUnixRefusesWhileAnotherBrokerHoldsTheLock(t *testing.T) {
	path := filepath.Join(shortTempDir(t), "broker.sock")
	first, err := listenUnix(path, 0o660)
	if err != nil {
		t.Fatal(err)
	}
	// Even with the socket file gone, as when a second broker races to
	// replace it, the lock keeps the second one out.
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if _, err := listenUnix(path, 0o660); err == nil || !strings.Contains(err.Error(), "another broker holds") {
		t.Fatalf("err = %v, want a refusal", err)
	}
	first.Close()
	second, err := listenUnix(path, 0o660)
	if err != nil {
		t.Fatalf("after the first broker closed: %v", err)
	}
	second.Close()
}
