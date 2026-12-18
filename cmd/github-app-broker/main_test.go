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

// TestCleanupWaitsForReloadRevocations removes a grant, then stops at once.
// GitHub is slow to revoke the removed grant's token, and stopping must wait
// for it.
func TestCleanupWaitsForReloadRevocations(t *testing.T) {
	var mu sync.Mutex
	var minted, revoked []string
	mux := http.NewServeMux()
	mux.HandleFunc("GET /repos/{owner}/{repo}/installation", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"id":42,"account":{"login":"ozen"}}`)
	})
	mux.HandleFunc("POST /app/installations/42/access_tokens", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		minted = append(minted, fmt.Sprintf("ghs_%d", len(minted)+1))
		w.WriteHeader(http.StatusCreated)
		fmt.Fprintf(w, `{"token":%q,"expires_at":%q}`, minted[len(minted)-1], time.Now().Add(time.Hour).Format(time.RFC3339))
	})
	mux.HandleFunc("DELETE /installation/token", func(w http.ResponseWriter, r *http.Request) {
		token := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		if token == "ghs_2" {
			time.Sleep(300 * time.Millisecond)
		}
		mu.Lock()
		revoked = append(revoked, token)
		mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	})
	github := httptest.NewTLSServer(mux)
	defer github.Close()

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
	write := func(conf string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(fmt.Sprintf(conf, github.URL)), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(daemonConfig + dev2Caller)
	d, err := newDaemon(path, broker.Options{HTTPClient: github.Client()})
	if err != nil {
		t.Fatal(err)
	}
	for _, addr := range []string{"10.20.30.11:1", "10.20.30.12:1"} {
		req := broker.Request{Method: "GET", Host: "api.github.com", URL: "/graphql", SNI: "api.github.com", RemoteAddr: addr}
		if dec := d.svc.Broker().Decide(context.Background(), req); dec.Action != broker.Inject {
			t.Fatalf("decision for %s = %+v, want a token", addr, dec)
		}
	}

	write(daemonConfig) // dev2, and its token ghs_2, leave
	d.reload()
	d.cleanup()

	mu.Lock()
	defer mu.Unlock()
	slices.Sort(revoked)
	if !slices.Equal(revoked, []string{"ghs_1", "ghs_2"}) {
		t.Errorf("revoked = %v, want both tokens revoked before cleanup returns", revoked)
	}
}
