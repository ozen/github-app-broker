// Package github creates and revokes GitHub App installation tokens.
package github

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	// maxResponseBytes caps how much of a GitHub response the client reads.
	maxResponseBytes = 1 << 20
	// maxMessageRunes caps the error message kept from a GitHub response.
	maxMessageRunes = 200
)

func truncate(s string, n int) string {
	runes := []rune(s)
	if len(runes) <= n {
		return s
	}
	return string(runes[:n]) + "…"
}

// App is a GitHub App's identity: the JWT issuer and its private key.
type App struct {
	// Issuer is the App's client ID or App ID.
	Issuer string
	Key    *rsa.PrivateKey
}

// Token is an installation access token.
type Token struct {
	Value     string
	ExpiresAt time.Time
}

// APIError is a non-2xx response from GitHub's API.
type APIError struct {
	Method  string
	Path    string
	Status  int
	Message string
}

func (e *APIError) Error() string {
	msg := e.Message
	if msg == "" {
		msg = http.StatusText(e.Status)
	}
	return fmt.Sprintf("GitHub API %s %s: %d %s", e.Method, e.Path, e.Status, msg)
}

// IsNotFound reports whether err is a 404 from GitHub's API.
func IsNotFound(err error) bool {
	return hasStatus(err, http.StatusNotFound)
}

// IsUnauthorized reports whether err is a 401 from GitHub's API, as for a
// token that has been revoked or has expired.
func IsUnauthorized(err error) bool {
	return hasStatus(err, http.StatusUnauthorized)
}

func hasStatus(err error, status int) bool {
	var apiErr *APIError
	return errors.As(err, &apiErr) && apiErr.Status == status
}

// Client calls GitHub's REST API as a GitHub App.
type Client struct {
	baseURL string
	http    *http.Client
	now     func() time.Time
}

// NewClient returns a client for the API at baseURL, such as
// https://api.github.com. A nil httpClient uses one with a 30-second timeout;
// a nil now uses time.Now.
func NewClient(baseURL string, httpClient *http.Client, now func() time.Time) *Client {
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 30 * time.Second}
	}
	if now == nil {
		now = time.Now
	}
	return &Client{baseURL: strings.TrimSuffix(baseURL, "/"), http: httpClient, now: now}
}

// InstallationID looks up the App's installation that covers owner/repo. It
// fails unless the installation belongs to owner: GitHub follows a moved
// repository to its new owner, whose installation would otherwise be used.
func (c *Client) InstallationID(ctx context.Context, app App, owner, repo string) (int64, error) {
	jwt, err := c.appJWT(app)
	if err != nil {
		return 0, err
	}
	var out struct {
		ID      int64 `json:"id"`
		Account struct {
			Login string `json:"login"`
		} `json:"account"`
	}
	path := "/repos/" + url.PathEscape(owner) + "/" + url.PathEscape(repo) + "/installation"
	if err := c.do(ctx, http.MethodGet, path, jwt, nil, &out); err != nil {
		return 0, err
	}
	if out.ID <= 0 {
		return 0, fmt.Errorf("GitHub API GET %s: no installation ID in the response", path)
	}
	if !strings.EqualFold(out.Account.Login, owner) {
		return 0, fmt.Errorf("GitHub API GET %s: the installation belongs to %q, not %s", path, out.Account.Login, owner)
	}
	return out.ID, nil
}

// CreateToken creates an installation token limited to repositories and
// permissions.
func (c *Client) CreateToken(ctx context.Context, app App, installationID int64, repositories []string, permissions map[string]string) (Token, error) {
	jwt, err := c.appJWT(app)
	if err != nil {
		return Token{}, err
	}
	body := struct {
		Repositories []string          `json:"repositories"`
		Permissions  map[string]string `json:"permissions"`
	}{repositories, permissions}
	var out struct {
		Token     string    `json:"token"`
		ExpiresAt time.Time `json:"expires_at"`
	}
	path := "/app/installations/" + strconv.FormatInt(installationID, 10) + "/access_tokens"
	if err := c.do(ctx, http.MethodPost, path, jwt, body, &out); err != nil {
		return Token{}, err
	}
	if out.Token == "" || out.ExpiresAt.IsZero() {
		return Token{}, fmt.Errorf("GitHub API POST %s: no token in the response", path)
	}
	return Token{Value: out.Token, ExpiresAt: out.ExpiresAt}, nil
}

// RevokeToken revokes an installation token before it expires.
func (c *Client) RevokeToken(ctx context.Context, token string) error {
	return c.do(ctx, http.MethodDelete, "/installation/token", token, nil, nil)
}

// nodeOwnerQuery asks for the account that owns the repository a node is in.
// Repository has an owner; the types in RepositoryNode, and the others listed,
// have a repository.
const nodeOwnerQuery = `query($id: ID!) {
  node(id: $id) {
    __typename
    ... on Repository { owner { login } }
    ... on RepositoryNode { repository { owner { login } } }
    ... on Label { repository { owner { login } } }
    ... on Milestone { repository { owner { login } } }
    ... on Ref { repository { owner { login } } }
    ... on Commit { repository { owner { login } } }
    ... on PullRequestReviewThread { repository { owner { login } } }
    ... on Release { repository { owner { login } } }
    ... on CheckRun { repository { owner { login } } }
    ... on CheckSuite { repository { owner { login } } }
    ... on Deployment { repository { owner { login } } }
  }
}`

// NodeOwner looks up a GraphQL node ID with token. found is false when GitHub
// can't resolve the ID for that token: the node doesn't exist, or it is in a
// repository the token doesn't cover. owner is the login of the account that
// owns the node's repository, or "" for a node outside any repository, such
// as a user.
func (c *Client) NodeOwner(ctx context.Context, token, id string) (owner string, found bool, err error) {
	body := struct {
		Query     string            `json:"query"`
		Variables map[string]string `json:"variables"`
	}{nodeOwnerQuery, map[string]string{"id": id}}
	type login struct {
		Login string `json:"login"`
	}
	var out struct {
		Data struct {
			Node *struct {
				Owner      *login `json:"owner"`
				Repository *struct {
					Owner login `json:"owner"`
				} `json:"repository"`
			} `json:"node"`
		} `json:"data"`
		Errors []struct {
			Type string `json:"type"`
		} `json:"errors"`
	}
	if err := c.do(ctx, http.MethodPost, "/graphql", token, body, &out); err != nil {
		return "", false, err
	}
	if node := out.Data.Node; node != nil {
		switch {
		case node.Owner != nil:
			return node.Owner.Login, true, nil
		case node.Repository != nil:
			return node.Repository.Owner.Login, true, nil
		}
		return "", true, nil
	}
	// GitHub answers an ID it can't resolve with a null node and a
	// NOT_FOUND error; any other error means the lookup itself failed.
	for _, e := range out.Errors {
		if e.Type != "NOT_FOUND" {
			return "", false, fmt.Errorf("GitHub GraphQL node lookup: %s error", truncate(e.Type, maxMessageRunes))
		}
	}
	return "", false, nil
}

// appJWT signs the short-lived JWT that authenticates as the App itself.
// GitHub accepts at most 10 minutes; iat is backdated for clock drift.
func (c *Client) appJWT(app App) (string, error) {
	now := c.now()
	claims, err := json.Marshal(struct {
		IssuedAt  int64  `json:"iat"`
		ExpiresAt int64  `json:"exp"`
		Issuer    string `json:"iss"`
	}{now.Add(-time.Minute).Unix(), now.Add(9 * time.Minute).Unix(), app.Issuer})
	if err != nil {
		return "", err
	}
	enc := base64.RawURLEncoding
	signed := enc.EncodeToString([]byte(`{"alg":"RS256","typ":"JWT"}`)) + "." + enc.EncodeToString(claims)
	digest := sha256.Sum256([]byte(signed))
	sig, err := rsa.SignPKCS1v15(rand.Reader, app.Key, crypto.SHA256, digest[:])
	if err != nil {
		return "", fmt.Errorf("signing the App JWT: %w", err)
	}
	return signed + "." + enc.EncodeToString(sig), nil
}

func (c *Client) do(ctx context.Context, method, path, bearer string, body, out any) error {
	var reqBody io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return err
		}
		reqBody = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, reqBody)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	req.Header.Set("User-Agent", "github-app-broker")
	req.Header.Set("Authorization", "Bearer "+bearer)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	limited := io.LimitReader(resp.Body, maxResponseBytes)
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		var msg struct {
			Message string `json:"message"`
		}
		// The message only explains the status, so a body that isn't JSON
		// still leaves a useful error.
		_ = json.NewDecoder(limited).Decode(&msg)
		return &APIError{Method: method, Path: path, Status: resp.StatusCode, Message: truncate(msg.Message, maxMessageRunes)}
	}
	if out == nil {
		return nil
	}
	if err := json.NewDecoder(limited).Decode(out); err != nil {
		return fmt.Errorf("GitHub API %s %s: reading the response: %w", method, path, err)
	}
	return nil
}
