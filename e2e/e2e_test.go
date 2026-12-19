//go:build e2e

// Package e2e runs the broker behind a real iron-proxy against the real GitHub.
// GitHub App tokens come from a fake token endpoint, so GitHub rejects them;
// what the test checks is how GitHub answers each request, which shows whether
// the broker added a token, removed the caller's credentials, or neither.
//
//	IRON_PROXY_BIN=/path/to/iron-proxy go test -tags e2e ./e2e
package e2e

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	transformv1 "github.com/ironsh/iron-proxy/gen/transform/v1"
	"google.golang.org/grpc"

	"github.com/ozen/github-app-broker/internal/broker"
	"github.com/ozen/github-app-broker/internal/config"
)

const brokerConfig = `
listen: %s
graphql_bodies: true
github: {api_url: %q}
apps:
  test:
    client_id: Iv23liTest
    private_key_file: app.pem
callers:
  local:
    sources: [127.0.0.1]
    grants:
      - app: test
        owner: octocat
        repositories: [Hello-World]
        permissions: {contents: read}
      - app: test
        owner: github
        repositories: [docs]
        permissions: {contents: read}
    default_owner: octocat
`

const proxyConfig = `
dns: {enabled: false}
proxy:
  http_listen: 127.0.0.1:0
  https_listen: 127.0.0.1:0
  tunnel_listen: %[1]s
tls:
  ca_cert: ca.crt
  ca_key: ca.key
metrics: {listen: 127.0.0.1:0}
transforms:
  - name: allowlist
    config:
      domains: [github.com, api.github.com]
  - name: grpc
    config:
      name: github-app-broker-graphql
      target: unix://%[2]s
      send_request_body: true
      rules:
        - host: api.github.com
          methods: [POST]
          paths: [/graphql]
  - name: grpc
    config:
      name: github-app-broker
      target: unix://%[2]s
      rules:
        - host: github.com
        - host: api.github.com
`

func TestBehindIronProxy(t *testing.T) {
	bin := os.Getenv("IRON_PROXY_BIN")
	if bin == "" {
		t.Skip("set IRON_PROXY_BIN to an iron-proxy binary")
	}
	dir, err := os.MkdirTemp("", "gab-e2e")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	socket := filepath.Join(dir, "broker.sock")
	caPool := writeCA(t, dir)
	writeAppKey(t, dir)

	// A fake App API that hands out tokens GitHub doesn't know.
	tokens := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/installation") {
			owner := strings.Split(r.URL.Path, "/")[2]
			fmt.Fprintf(w, `{"id":%d,"account":{"login":%q}}`, len(owner), owner)
			return
		}
		w.WriteHeader(http.StatusCreated)
		fmt.Fprintf(w, `{"token":%q,"expires_at":%q}`, fakeToken, time.Now().Add(time.Hour).Format(time.RFC3339))
	}))
	t.Cleanup(tokens.Close)

	cfg, err := config.Parse([]byte(fmt.Sprintf(brokerConfig, socket, tokens.URL)), dir)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	server := grpc.NewServer()
	transformv1.RegisterTransformServiceServer(server, broker.NewService(broker.New(cfg, broker.Options{HTTPClient: tokens.Client()})))
	go func() { _ = server.Serve(listener) }() // Serve returns when the test stops it.
	t.Cleanup(server.Stop)

	tunnel := freeAddr(t)
	if err := os.WriteFile(filepath.Join(dir, "proxy.yaml"), []byte(fmt.Sprintf(proxyConfig, tunnel, socket)), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	proxy := exec.CommandContext(ctx, bin, "-config", "proxy.yaml")
	proxy.Dir = dir
	audit := &syncBuffer{}
	proxy.Stdout, proxy.Stderr = audit, audit
	if err := proxy.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cancel()
		_ = proxy.Wait() // killed by cancel
		if t.Failed() {
			t.Logf("iron-proxy output:\n%s", audit.String())
		}
	})
	waitForPort(t, tunnel)

	client := &http.Client{
		Timeout: 30 * time.Second,
		// Show GitHub's redirect from plain HTTP instead of following it.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{
			Proxy:           http.ProxyURL(&url.URL{Scheme: "http", Host: tunnel}),
			TLSClientConfig: &tls.Config{RootCAs: caPool},
		},
	}
	send := func(method, rawURL, auth, body string) (int, string) {
		t.Helper()
		req, err := http.NewRequest(method, rawURL, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("User-Agent", "github-app-broker-e2e")
		if auth != "" {
			req.Header.Set("Authorization", auth)
		}
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16)) // only used in messages
		return resp.StatusCode, string(respBody)
	}
	get := func(rawURL, auth string) (int, string) {
		t.Helper()
		return send(http.MethodGet, rawURL, auth, "")
	}

	// Granted repository: the broker adds its (fake) token, so GitHub says
	// the credentials are bad, though the repository is public.
	if status, body := get("https://api.github.com/repos/octocat/Hello-World", ""); status != 401 || !strings.Contains(body, "Bad credentials") {
		t.Errorf("granted repository: %d %s; want 401 Bad credentials", status, body)
	}
	if status, _ := get("https://github.com/octocat/Hello-World.git/info/refs?service=git-upload-pack", ""); status != 401 {
		t.Errorf("granted repository over git: %d; want 401", status)
	}
	// Repository outside the grant: the broker removes the caller's bogus
	// credentials, so GitHub serves the public repository.
	if status, body := get("https://api.github.com/repos/torvalds/linux", "Bearer bogus"); status != 200 {
		t.Errorf("other repository: %d %s; want 200", status, body)
	}
	if status, _ := get("https://github.com/torvalds/linux.git/info/refs?service=git-upload-pack", "Basic eDp5"); status != 200 {
		t.Errorf("other repository over git: %d; want 200", status)
	}
	// Plain HTTP to a granted repository: iron-proxy would forward it
	// unencrypted, so the broker adds no token, and GitHub redirects the
	// anonymous request to HTTPS.
	if status, body := get("http://api.github.com/repos/octocat/Hello-World", ""); status != http.StatusMovedPermanently {
		t.Errorf("plain HTTP: %d %s; want GitHub's 301 to HTTPS", status, body)
	}
	// GraphQL naming the second grant's owner: the transform with bodies
	// adds that grant's (fake) token, and the other leaves the request alone.
	query := `{"query":"query($owner: String!) { repositoryOwner(login: $owner) { id } }","variables":{"owner":"github"}}`
	if status, body := send(http.MethodPost, "https://api.github.com/graphql", "Bearer bogus", query); status != 401 || !strings.Contains(body, "Bad credentials") {
		t.Errorf("GraphQL: %d %s; want 401 Bad credentials", status, body)
	}
	// A GraphQL request larger than iron-proxy's max_request_body_bytes,
	// 1 MiB by default, which it would forward cut off.
	large := `{"query":"{ viewer { login } }","variables":{"pad":"` + strings.Repeat("x", 3<<19) + `"}}`
	if status, body := send(http.MethodPost, "https://api.github.com/graphql", "", large); status != http.StatusRequestEntityTooLarge {
		t.Errorf("large GraphQL request: %d %s; want 413 from the broker", status, body)
	}

	log := audit.String()
	for _, want := range []string{`"decision":"inject"`, `"decision":"strip"`, `"reason":"not_tls"`,
		`"owner":"github"`, `"owner_from":"request"`, `"reason":"graphql_elsewhere"`, `"reason":"body_cut_off"`} {
		if !strings.Contains(log, want) {
			t.Errorf("iron-proxy's audit log lacks %s", want)
		}
	}
	for _, token := range []string{fakeToken, base64.StdEncoding.EncodeToString([]byte("x-access-token:" + fakeToken))} {
		if strings.Contains(log, token) {
			t.Errorf("iron-proxy's audit log holds the token as %s", token)
		}
	}
}

const fakeToken = "ghs_e2eNotARealToken"

func writeCA(t *testing.T, dir string) *x509.CertPool {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "github-app-broker e2e CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	writePEM(t, filepath.Join(dir, "ca.crt"), "CERTIFICATE", der)
	writePEM(t, filepath.Join(dir, "ca.key"), "RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(key))
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return pool
}

func writeAppKey(t *testing.T, dir string) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	writePEM(t, filepath.Join(dir, "app.pem"), "RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(key))
}

func writePEM(t *testing.T, path, blockType string, der []byte) {
	t.Helper()
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: blockType, Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
}

func freeAddr(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().String()
}

func waitForPort(t *testing.T, addr string) {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		if conn, err := net.Dial("tcp", addr); err == nil {
			conn.Close()
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("iron-proxy didn't listen on %s", addr)
}

// syncBuffer collects iron-proxy's output from its own goroutines.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}
