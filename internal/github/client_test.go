package github

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

var now = time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)

func testApp(t *testing.T) App {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return App{Issuer: "Iv23liExample", Key: key}
}

// verifyJWT checks an App JWT's signature and returns its claims.
func verifyJWT(t *testing.T, app App, header string) map[string]any {
	t.Helper()
	jwt, ok := strings.CutPrefix(header, "Bearer ")
	if !ok {
		t.Fatalf("Authorization = %q, want a Bearer JWT", header)
	}
	parts := strings.Split(jwt, ".")
	if len(parts) != 3 {
		t.Fatalf("JWT has %d parts, want 3", len(parts))
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(&app.Key.PublicKey, crypto.SHA256, digest[:], sig); err != nil {
		t.Fatalf("JWT signature: %v", err)
	}
	head, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		t.Fatal(err)
	}
	if string(head) != `{"alg":"RS256","typ":"JWT"}` {
		t.Errorf("JWT header = %s", head)
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	var claims map[string]any
	if err := json.Unmarshal(payload, &claims); err != nil {
		t.Fatal(err)
	}
	return claims
}

func newClient(t *testing.T, handler http.HandlerFunc) *Client {
	t.Helper()
	srv := httptest.NewTLSServer(handler)
	t.Cleanup(srv.Close)
	return NewClient(srv.URL+"/", srv.Client(), func() time.Time { return now })
}

func TestCreateToken(t *testing.T) {
	app := testApp(t)
	c := newClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/app/installations/42/access_tokens" {
			t.Errorf("request = %s %s", r.Method, r.URL.Path)
		}
		claims := verifyJWT(t, app, r.Header.Get("Authorization"))
		if claims["iss"] != "Iv23liExample" || claims["iat"] != float64(now.Add(-time.Minute).Unix()) || claims["exp"] != float64(now.Add(9*time.Minute).Unix()) {
			t.Errorf("claims = %v", claims)
		}
		if got := r.Header.Get("X-GitHub-Api-Version"); got != "2022-11-28" {
			t.Errorf("API version = %q", got)
		}
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
		}
		if want := `{"repositories":["sidepulse","devtools"],"permissions":{"contents":"write"}}`; string(body) != want {
			t.Errorf("body = %s, want %s", body, want)
		}
		w.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(w, `{"token":"ghs_abc","expires_at":"2026-12-18T13:00:00Z"}`)
	})
	tok, err := c.CreateToken(context.Background(), app, 42, []string{"sidepulse", "devtools"}, map[string]string{"contents": "write"})
	if err != nil {
		t.Fatal(err)
	}
	if tok.Value != "ghs_abc" || !tok.ExpiresAt.Equal(now.Add(time.Hour)) {
		t.Errorf("token = %+v", tok)
	}
}

func TestCreateTokenWithoutToken(t *testing.T) {
	c := newClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(w, `{}`)
	})
	_, err := c.CreateToken(context.Background(), testApp(t), 1, []string{"r"}, map[string]string{"contents": "read"})
	if err == nil || !strings.Contains(err.Error(), "no token") {
		t.Fatalf("err = %v, want a missing token error", err)
	}
}

func TestInstallationID(t *testing.T) {
	app := testApp(t)
	c := newClient(t, func(w http.ResponseWriter, r *http.Request) {
		verifyJWT(t, app, r.Header.Get("Authorization"))
		switch r.URL.Path {
		case "/repos/ozen/sidepulse/installation":
			_, _ = io.WriteString(w, `{"id":42,"account":{"login":"Ozen"}}`)
		case "/repos/ozen/moved/installation":
			// GitHub follows a transferred repository to its new owner.
			_, _ = io.WriteString(w, `{"id":43,"account":{"login":"beta"}}`)
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, `{"message":"Not Found"}`)
		}
	})
	id, err := c.InstallationID(context.Background(), app, "ozen", "sidepulse")
	if err != nil || id != 42 {
		t.Fatalf("InstallationID = %d, %v; want 42", id, err)
	}
	_, err = c.InstallationID(context.Background(), app, "ozen", "missing")
	if !IsNotFound(err) || !strings.Contains(err.Error(), "404 Not Found") {
		t.Fatalf("err = %v, want a 404 with GitHub's message", err)
	}
	_, err = c.InstallationID(context.Background(), app, "ozen", "moved")
	if err == nil || !strings.Contains(err.Error(), `belongs to "beta", not ozen`) {
		t.Fatalf("err = %v, want a refusal of another owner's installation", err)
	}
}

func TestAPIErrorMessageIsTruncated(t *testing.T) {
	long := strings.Repeat("é", 500)
	c := newClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnprocessableEntity)
		_, _ = io.WriteString(w, `{"message":"`+long+`"}`)
	})
	err := c.RevokeToken(context.Background(), "ghs_abc")
	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr.Status != 422 || apiErr.Message != strings.Repeat("é", maxMessageRunes)+"…" {
		t.Fatalf("err = %v, want a 422 with the message cut to %d characters", err, maxMessageRunes)
	}
}

func TestRevokeToken(t *testing.T) {
	revoked := ""
	c := newClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodDelete || r.URL.Path != "/installation/token" {
			t.Errorf("request = %s %s", r.Method, r.URL.Path)
		}
		revoked = r.Header.Get("Authorization")
		w.WriteHeader(http.StatusNoContent)
	})
	if err := c.RevokeToken(context.Background(), "ghs_abc"); err != nil {
		t.Fatal(err)
	}
	if revoked != "Bearer ghs_abc" {
		t.Errorf("Authorization = %q, want the token itself", revoked)
	}
}

func TestAPIErrorWithoutJSON(t *testing.T) {
	c := newClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
		_, _ = io.WriteString(w, "<html>upstream error</html>")
	})
	err := c.RevokeToken(context.Background(), "ghs_abc")
	if err == nil || err.Error() != "GitHub API DELETE /installation/token: 502 Bad Gateway" {
		t.Fatalf("err = %v", err)
	}
}

func TestNodeOwner(t *testing.T) {
	// The answers are GitHub's, as seen for each kind of node.
	answers := map[string]string{
		"R_repo":    `{"data":{"node":{"__typename":"Repository","owner":{"login":"Ozen"}}}}`,
		"PR_pull":   `{"data":{"node":{"__typename":"PullRequest","repository":{"owner":{"login":"ozen-org"}}}}}`,
		"U_user":    `{"data":{"node":{"__typename":"User"}}}`,
		"R_hidden":  `{"data":{"node":null},"errors":[{"type":"NOT_FOUND","path":["node"],"message":"Could not resolve to a node with the global id of 'R_hidden'."}]}`,
		"R_limited": `{"data":{"node":null},"errors":[{"type":"RATE_LIMITED","message":"API rate limit exceeded"}]}`,
	}
	c := newClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/graphql" {
			t.Errorf("request = %s %s", r.Method, r.URL.Path)
		}
		if got := r.Header.Get("Authorization"); got != "Bearer ghs_abc" {
			t.Errorf("Authorization = %q, want the installation token", got)
		}
		var req struct {
			Query     string            `json:"query"`
			Variables map[string]string `json:"variables"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Error(err)
		}
		if !strings.Contains(req.Query, "node(id: $id)") {
			t.Errorf("query = %s", req.Query)
		}
		answer, ok := answers[req.Variables["id"]]
		if !ok {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		_, _ = io.WriteString(w, answer)
	})
	cases := []struct {
		id      string
		owner   string
		found   bool
		wantErr string
	}{
		{id: "R_repo", owner: "Ozen", found: true},
		{id: "PR_pull", owner: "ozen-org", found: true},
		{id: "U_user", owner: "", found: true},
		{id: "R_hidden", found: false},
		{id: "R_limited", wantErr: "RATE_LIMITED"},
		{id: "R_outage", wantErr: "502"},
	}
	for _, tc := range cases {
		owner, found, err := c.NodeOwner(context.Background(), "ghs_abc", tc.id)
		if tc.wantErr != "" {
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("%s: err = %v, want one mentioning %s", tc.id, err, tc.wantErr)
			}
			continue
		}
		if err != nil || owner != tc.owner || found != tc.found {
			t.Errorf("%s: NodeOwner = %q, %v, %v; want %q, %v", tc.id, owner, found, err, tc.owner, tc.found)
		}
	}
}
