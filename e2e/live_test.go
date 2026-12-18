//go:build live

// The live test runs the broker against the real GitHub with a real App. It
// checks what fake tokens can't: that a token reaches only its grant's
// repositories and permissions, and that GitHub refuses it once the broker
// revokes it. It only reads from GitHub.
//
//	GAB_LIVE_CLIENT_ID=Iv23li... GAB_LIVE_KEY_FILE=/path/to/app.pem \
//	GAB_LIVE_OWNER=owner GAB_LIVE_REPO=repo go test -tags live ./e2e
//
// The App needs Contents and Pull requests read access on the repository,
// which should be private: GitHub shows a public one to any token.
package e2e

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/ozen/github-app-broker/internal/broker"
	"github.com/ozen/github-app-broker/internal/config"
)

const liveConfig = `
listen: /run/github-app-broker/broker.sock
apps:
  live: {client_id: %q, private_key_file: %q}
callers:
  local:
    sources: [127.0.0.1]
    grants:
      - {app: live, owner: %q, repositories: [%q], permissions: {%s}}
`

func TestLive(t *testing.T) {
	env := func(name string) string {
		v := os.Getenv(name)
		if v == "" {
			t.Skipf("set %s", name)
		}
		return v
	}
	clientID, keyFile := env("GAB_LIVE_CLIENT_ID"), env("GAB_LIVE_KEY_FILE")
	owner, repo := env("GAB_LIVE_OWNER"), env("GAB_LIVE_REPO")
	parse := func(permissions string) *config.Config {
		t.Helper()
		cfg, err := config.Parse(fmt.Appendf(nil, liveConfig, clientID, keyFile, owner, repo, permissions), "/")
		if err != nil {
			t.Fatal(err)
		}
		return cfg
	}
	ctx := context.Background()
	repoPath := "/repos/" + owner + "/" + repo

	b := broker.New(parse("contents: read"), broker.Options{})
	first := liveToken(t, b, repoPath)
	if status, _ := liveGet(t, first, repoPath); status != http.StatusOK {
		t.Fatalf("granted repository: %d; want 200", status)
	}
	// The installation may reach more repositories; the token reaches one.
	var listed struct {
		Repositories []struct {
			FullName string `json:"full_name"`
		} `json:"repositories"`
	}
	status, body := liveGet(t, first, "/installation/repositories")
	if err := json.Unmarshal(body, &listed); status != http.StatusOK || err != nil {
		t.Fatalf("listing the token's repositories: %d %v", status, err)
	}
	var names []string
	for _, r := range listed.Repositories {
		names = append(names, r.FullName)
	}
	if want := []string{owner + "/" + repo}; !slices.Equal(names, want) {
		t.Errorf("the token reaches %v; want %v", names, want)
	}
	// The grant has no pull requests permission, though the App does.
	if status, _ := liveGet(t, first, repoPath+"/pulls"); status != http.StatusForbidden {
		t.Errorf("pull requests without the permission: %d; want 403", status)
	}

	// Changing the grant retires its token. Once revoked, GitHub refuses it.
	next, retired := b.Next(parse("contents: read, pull_requests: read"))
	if n := retired.Revoke(ctx); n != 0 {
		t.Fatalf("%d tokens weren't revoked", n)
	}
	waitForRefusal(t, first, "the token of a changed grant")
	second := liveToken(t, next, repoPath)
	if second == first {
		t.Fatal("the changed grant got the retired token")
	}
	if status, _ := liveGet(t, second, repoPath+"/pulls"); status != http.StatusOK {
		t.Errorf("pull requests after the reload added the permission: %d; want 200", status)
	}

	// Stopping revokes the rest.
	if n := next.RetireAll().Revoke(ctx); n != 0 {
		t.Fatalf("%d tokens weren't revoked", n)
	}
	waitForRefusal(t, second, "the token after stopping")
}

// liveToken returns the Authorization value the broker adds to a request for
// path, as from the configured caller over TLS.
func liveToken(t *testing.T, b *broker.Broker, path string) string {
	t.Helper()
	d := b.Decide(context.Background(), broker.Request{
		Method:     http.MethodGet,
		Host:       "api.github.com",
		URL:        path,
		SNI:        "api.github.com",
		RemoteAddr: "127.0.0.1:50000",
	})
	if d.Action != broker.Inject {
		t.Fatalf("the broker didn't add a token: action %d, %d %s", d.Action, d.Status, d.Message)
	}
	return d.Authorization
}

func liveGet(t *testing.T, auth, path string) (int, []byte) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, "https://api.github.com"+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", auth)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "github-app-broker-live")
	client := &http.Client{Timeout: 30 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, body
}

// waitForRefusal waits for GitHub to answer 401 to the token, allowing for a
// revocation to take a moment to reach every server.
func waitForRefusal(t *testing.T, auth, what string) {
	t.Helper()
	start := time.Now()
	var status int
	for range 10 {
		if status, _ = liveGet(t, auth, "/installation/repositories"); status == http.StatusUnauthorized {
			t.Logf("GitHub refused %s after %v", what, time.Since(start).Round(100*time.Millisecond))
			return
		}
		time.Sleep(time.Second)
	}
	t.Errorf("GitHub still answers %d to %s; want 401", status, what)
}
