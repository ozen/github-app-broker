// Package broker decides, for each request iron-proxy passes on, which caller
// sent it and which token, if any, it gets.
package broker

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/ozen/github-app-broker/internal/config"
	"github.com/ozen/github-app-broker/internal/github"
)

const (
	// refreshBefore is how long before it expires a cached token is replaced.
	// Installation tokens last an hour.
	refreshBefore = 10 * time.Minute
	// fallbackMin is how long a cached token must still be valid to be used
	// when replacing it fails.
	fallbackMin = time.Minute
)

// errRetired is returned for a grant that left the configuration while a
// request for it was in flight.
var errRetired = errors.New("the grant left the configuration")

// Options are the broker's dependencies. The zero value is usable.
type Options struct {
	Logger     *slog.Logger
	HTTPClient *http.Client
	Now        func() time.Time
}

// Broker holds one configuration's callers, grants and cached tokens. A new
// configuration gets a new Broker; see Next.
type Broker struct {
	opts    Options
	gh      *github.Client
	callers []*caller
}

type caller struct {
	name     string
	prefixes []netip.Prefix
	token    string
	grants   []*grant
	// defaultGrant serves requests that name no repository.
	defaultGrant *grant
}

type grant struct {
	caller      string
	owner       string
	app         github.App
	repos       []string
	repoSet     map[string]bool
	permissions map[string]string
	// fingerprint identifies the grant across reloads, so an unchanged grant
	// keeps its token and a changed one gets a new token.
	fingerprint string
	cache       *tokenCache
}

type tokenCache struct {
	mu sync.Mutex
	// installationID is the App's installation on the grant's owner.
	installationID int64
	token          github.Token
	// superseded are replaced tokens that may still be valid. They are kept
	// so that retiring the grant revokes them too.
	superseded []github.Token
	// retired is set when the grant leaves the configuration. A retired cache
	// creates no more tokens.
	retired bool
}

// New builds a broker for a checked configuration.
func New(cfg *config.Config, opts Options) *Broker {
	if opts.Logger == nil {
		opts.Logger = slog.New(slog.DiscardHandler)
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	b := &Broker{
		opts: opts,
		gh:   github.NewClient(cfg.GitHub.APIURL, opts.HTTPClient, opts.Now),
	}
	for _, name := range slices.Sorted(maps.Keys(cfg.Callers)) {
		cc := cfg.Callers[name]
		c := &caller{name: name, prefixes: cc.Prefixes, token: cc.Token}
		for _, cg := range cc.Grants {
			app := cfg.Apps[cg.App]
			g := &grant{
				caller:      name,
				owner:       cg.Owner,
				app:         github.App{Issuer: app.Issuer, Key: app.Key},
				repos:       slices.Clone(cg.Repositories),
				repoSet:     map[string]bool{},
				permissions: maps.Clone(cg.Permissions),
				cache:       &tokenCache{},
			}
			for _, r := range cg.Repositories {
				g.repoSet[strings.ToLower(r)] = true
			}
			g.fingerprint = fingerprint(cfg.GitHub.APIURL, g)
			c.grants = append(c.grants, g)
		}
		switch {
		case len(c.grants) == 1:
			c.defaultGrant = c.grants[0]
		case cc.DefaultOwner != "":
			c.defaultGrant = c.grantForOwner(cc.DefaultOwner)
		}
		b.callers = append(b.callers, c)
	}
	return b
}

// Next builds the broker for a new configuration. Grants that didn't change
// keep their cached tokens. The returned function revokes the tokens of the
// grants that changed or left, and stops them from creating new ones.
func (b *Broker) Next(cfg *config.Config) (*Broker, func(context.Context)) {
	next := New(cfg, b.opts)
	old := map[string]*tokenCache{}
	for _, g := range b.grants() {
		old[g.fingerprint] = g.cache
	}
	for _, g := range next.grants() {
		if cache, ok := old[g.fingerprint]; ok {
			g.cache = cache
			delete(old, g.fingerprint)
		}
	}
	return next, func(ctx context.Context) {
		for _, cache := range old {
			b.retire(ctx, cache)
		}
	}
}

// RevokeAll revokes every token the broker created that may still be valid,
// as when it stops.
func (b *Broker) RevokeAll(ctx context.Context) {
	for _, g := range b.grants() {
		b.retire(ctx, g.cache)
	}
}

// retire revokes a cache's current and superseded tokens and stops it from
// creating new ones.
func (b *Broker) retire(ctx context.Context, cache *tokenCache) {
	cache.mu.Lock()
	tokens := append(slices.Clone(cache.superseded), cache.token)
	cache.token = github.Token{}
	cache.superseded = nil
	cache.retired = true
	cache.mu.Unlock()
	now := b.opts.Now()
	for _, tok := range tokens {
		if tok.Value == "" || !tok.ExpiresAt.After(now) {
			continue
		}
		if err := b.gh.RevokeToken(ctx, tok.Value); err != nil {
			b.opts.Logger.Warn("could not revoke a token; it expires on its own", "expires_at", tok.ExpiresAt, "error", err)
		}
	}
}

func (b *Broker) grants() []*grant {
	var all []*grant
	for _, c := range b.callers {
		all = append(all, c.grants...)
	}
	return all
}

// Request is what the broker needs to know about a proxied request.
type Request struct {
	Method string
	// Host is the request's Host header.
	Host string
	// URL is the request target, a path or an absolute URL.
	URL string
	// SNI is the server name from the TLS handshake the request came in on.
	// It is empty for a request that came in over plain HTTP.
	SNI string
	// RemoteAddr is the address the request came from, as host:port.
	RemoteAddr string
	// Authorization holds the request's Authorization header values.
	Authorization []string
}

// Action is what to do with a request.
type Action int

const (
	// Ignore leaves the request alone: it isn't a request to a GitHub host.
	Ignore Action = iota
	// Strip removes the request's credentials and forwards it.
	Strip
	// Inject replaces the request's credentials with a token.
	Inject
	// Reject answers the request without forwarding it.
	Reject
)

// Decision is the broker's answer for one request.
type Decision struct {
	Action Action
	// Authorization is the header value to send, for Inject.
	Authorization string
	// Status and Message are the response, for Reject. The message goes to
	// the caller, so it holds nothing from GitHub's responses.
	Status  int
	Message string
	// Annotations go into iron-proxy's audit log. They never hold a token.
	Annotations map[string]string
}

// Decide finds the request's caller and the token, if any, it gets.
func (b *Broker) Decide(ctx context.Context, req Request) Decision {
	host, hostName, ok := lookupHost(req.Host)
	// iron-proxy also runs its transforms on the CONNECT that opens a
	// tunnel. That request isn't forwarded; the requests inside the tunnel
	// are decided on their own.
	if !ok || req.Method == http.MethodConnect {
		return Decision{Action: Ignore, Annotations: map[string]string{"decision": "ignore"}}
	}
	callers := b.identify(req.RemoteAddr, req.Authorization)
	switch len(callers) {
	case 0:
		return reject(http.StatusForbidden, "unknown_caller", nil,
			"github-app-broker: this client is not a configured caller")
	case 1:
	default:
		names := make([]string, len(callers))
		for i, c := range callers {
			names[i] = c.name
		}
		b.opts.Logger.Warn("a request matches several callers", "callers", names, "remote_addr", req.RemoteAddr)
		return reject(http.StatusForbidden, "ambiguous_caller", map[string]string{"callers": strings.Join(names, ",")},
			"github-app-broker: this request matches more than one caller")
	}
	c := callers[0]

	t := target{}
	if path, ok := escapedPath(req.URL); ok {
		t = parseTarget(host.paths, path)
	}
	ann := map[string]string{"caller": c.name, "target": t.String()}
	// A token goes only into a request that came in over TLS for the same
	// host, so that iron-proxy forwards it over TLS too.
	if req.SNI == "" || canonicalHost(req.SNI) != hostName {
		return b.strip(c, t, ann, "not_tls")
	}
	var g *grant
	switch t.kind {
	case repoTarget:
		g = c.grantFor(t.owner, t.repo)
	case accountTarget:
		g = c.defaultGrant
	}
	if g == nil {
		return b.strip(c, t, ann, "not_granted")
	}
	tok, err := b.token(ctx, g)
	if err != nil {
		b.opts.Logger.Error("could not get a token", "caller", c.name, "owner", g.owner, "error", err)
		return reject(http.StatusBadGateway, "token_unavailable", ann, tokenErrorMessage(c.name, g.owner, err))
	}
	ann["decision"] = "inject"
	ann["owner"] = g.owner
	ann["token_expires_at"] = tok.ExpiresAt.UTC().Format(time.RFC3339)
	b.opts.Logger.Debug("adding a token", "caller", c.name, "target", t.String())
	return Decision{Action: Inject, Authorization: authorization(host, tok.Value), Annotations: ann}
}

func (b *Broker) strip(c *caller, t target, ann map[string]string, reason string) Decision {
	ann["decision"] = "strip"
	ann["reason"] = reason
	b.opts.Logger.Debug("forwarding without credentials", "caller", c.name, "target", t.String(), "reason", reason)
	return Decision{Action: Strip, Annotations: ann}
}

func reject(status int, reason string, ann map[string]string, msg string) Decision {
	if ann == nil {
		ann = map[string]string{}
	}
	ann["decision"] = "reject"
	ann["reason"] = reason
	return Decision{Action: Reject, Status: status, Message: msg, Annotations: ann}
}

// tokenErrorMessage tells the caller why it got no token, without passing on
// anything GitHub said. The broker's log has the details.
func tokenErrorMessage(callerName, owner string, err error) string {
	msg := fmt.Sprintf("github-app-broker: could not get a token for %s in %s", callerName, owner)
	var apiErr *github.APIError
	switch {
	case errors.Is(err, errRetired):
		return msg + ": the configuration changed while the request was in flight; retry it"
	case errors.As(err, &apiErr):
		return fmt.Sprintf("%s: GitHub answered %d; see the broker's log", msg, apiErr.Status)
	}
	return msg + "; see the broker's log"
}

// identify returns the callers a request matches. Exactly one is expected.
func (b *Broker) identify(remoteAddr string, auth []string) []*caller {
	addr := parseRemoteAddr(remoteAddr)
	presented := presentedTokens(auth)
	var matches []*caller
	for _, c := range b.callers {
		if len(c.prefixes) > 0 && !(addr.IsValid() && contains(c.prefixes, addr)) {
			continue
		}
		if c.token != "" && !hasToken(presented, c.token) {
			continue
		}
		matches = append(matches, c)
	}
	return matches
}

func (c *caller) grantFor(owner, repo string) *grant {
	g := c.grantForOwner(owner)
	if g == nil || !g.repoSet[strings.ToLower(repo)] {
		return nil
	}
	return g
}

func (c *caller) grantForOwner(owner string) *grant {
	for _, g := range c.grants {
		if strings.EqualFold(g.owner, owner) {
			return g
		}
	}
	return nil
}

// token returns the grant's cached token, or creates one when the cached one
// is missing or about to expire.
func (b *Broker) token(ctx context.Context, g *grant) (github.Token, error) {
	cache := g.cache
	cache.mu.Lock()
	defer cache.mu.Unlock()
	if cache.retired {
		return github.Token{}, errRetired
	}
	now := b.opts.Now()
	if cache.token.Value != "" && cache.token.ExpiresAt.Sub(now) > refreshBefore {
		return cache.token, nil
	}
	tok, err := b.createToken(ctx, g)
	if err != nil {
		if cache.token.Value != "" && cache.token.ExpiresAt.Sub(now) > fallbackMin {
			b.opts.Logger.Warn("could not replace a token; using the current one until it expires",
				"caller", g.caller, "owner", g.owner, "expires_at", cache.token.ExpiresAt, "error", err)
			return cache.token, nil
		}
		return github.Token{}, err
	}
	var valid []github.Token
	for _, old := range append(slices.Clone(cache.superseded), cache.token) {
		if old.Value != "" && old.ExpiresAt.After(now) {
			valid = append(valid, old)
		}
	}
	cache.superseded = valid
	cache.token = tok
	return tok, nil
}

// createToken asks GitHub for a new token. The caller holds g.cache.mu.
func (b *Broker) createToken(ctx context.Context, g *grant) (github.Token, error) {
	cache := g.cache
	if cache.installationID == 0 {
		id, err := b.gh.InstallationID(ctx, g.app, g.owner, g.repos[0])
		if err != nil {
			return github.Token{}, fmt.Errorf("finding the App's installation on %s: %w", g.owner, err)
		}
		cache.installationID = id
	}
	tok, err := b.gh.CreateToken(ctx, g.app, cache.installationID, g.repos, g.permissions)
	if err != nil {
		if github.IsNotFound(err) {
			// The App may have been installed again, with a new ID.
			cache.installationID = 0
		}
		return github.Token{}, err
	}
	b.opts.Logger.Info("created a token", "caller", g.caller, "owner", g.owner, "expires_at", tok.ExpiresAt)
	return tok, nil
}

func authorization(host githubHost, token string) string {
	if host.basic {
		return "Basic " + base64.StdEncoding.EncodeToString([]byte("x-access-token:"+token))
	}
	return "Bearer " + token
}

// escapedPath returns a request target's path, still percent-encoded. The
// target is a path, as in a request line, or an absolute URL. A path is parsed
// as a request URI: url.Parse would read //repos/x as host "repos" and path
// "/x".
func escapedPath(target string) (string, bool) {
	var u *url.URL
	var err error
	if strings.HasPrefix(target, "/") {
		u, err = url.ParseRequestURI(target)
	} else {
		u, err = url.Parse(target)
		if err == nil && (u.Scheme != "http" && u.Scheme != "https" || u.Host == "") {
			return "", false
		}
	}
	if err != nil {
		return "", false
	}
	return u.EscapedPath(), true
}

func parseRemoteAddr(s string) netip.Addr {
	if ap, err := netip.ParseAddrPort(s); err == nil {
		return ap.Addr().WithZone("").Unmap()
	}
	if addr, err := netip.ParseAddr(s); err == nil {
		return addr.WithZone("").Unmap()
	}
	return netip.Addr{}
}

func contains(prefixes []netip.Prefix, addr netip.Addr) bool {
	for _, p := range prefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// presentedTokens returns the credentials in Authorization header values:
// the token of a Bearer or token header, and both halves of Basic auth.
func presentedTokens(values []string) []string {
	var tokens []string
	for _, v := range values {
		scheme, rest, ok := strings.Cut(strings.TrimSpace(v), " ")
		if !ok {
			continue
		}
		rest = strings.TrimSpace(rest)
		switch strings.ToLower(scheme) {
		case "bearer", "token":
			tokens = append(tokens, rest)
		case "basic":
			decoded, err := base64.StdEncoding.DecodeString(rest)
			if err != nil {
				continue
			}
			user, pass, _ := strings.Cut(string(decoded), ":")
			tokens = append(tokens, user, pass)
		}
	}
	return tokens
}

func hasToken(presented []string, token string) bool {
	found := false
	for _, p := range presented {
		if subtle.ConstantTimeCompare([]byte(p), []byte(token)) == 1 {
			found = true
		}
	}
	return found
}

func fingerprint(apiURL string, g *grant) string {
	h := sha256.New()
	write := func(s string) {
		fmt.Fprintf(h, "%d:%s;", len(s), s)
	}
	write(apiURL)
	write(g.caller)
	write(strings.ToLower(g.owner))
	write(g.app.Issuer)
	if der, err := x509.MarshalPKIXPublicKey(&g.app.Key.PublicKey); err == nil {
		write(string(der))
	}
	repos := slices.Sorted(maps.Keys(g.repoSet))
	write(fmt.Sprint(len(repos)))
	for _, r := range repos {
		write(r)
	}
	for _, p := range slices.Sorted(maps.Keys(g.permissions)) {
		write(p + "=" + g.permissions[p])
	}
	return hex.EncodeToString(h.Sum(nil))
}
