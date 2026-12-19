// Package config loads and checks the broker's configuration file.
//
// Every access rule lives here, in the file: which callers exist, how each is
// recognized, and which repositories and permissions it gets. The code holds
// no policy of its own.
package config

import (
	"bytes"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"
)

// DefaultAPIURL is GitHub's REST API on github.com.
const DefaultAPIURL = "https://api.github.com"

// MinTokenLength keeps placeholder tokens long enough that they can't be guessed.
const MinTokenLength = 24

// Config is the broker's configuration file.
type Config struct {
	// Listen is the path of the Unix socket iron-proxy connects to.
	Listen string `yaml:"listen"`
	// SocketMode is the socket's file mode, in octal. Default 0660.
	SocketMode string `yaml:"socket_mode"`
	// GraphQLBodies says that iron-proxy sends POST api.github.com/graphql
	// requests, bodies included, through a grpc transform of their own. The
	// broker then decides each GraphQL request there, from the owners and
	// node IDs its body names, and leaves the copies that reach it without a
	// body, from the other transform, alone.
	GraphQLBodies bool               `yaml:"graphql_bodies"`
	GitHub        GitHub             `yaml:"github"`
	Apps          map[string]*App    `yaml:"apps"`
	Callers       map[string]*Caller `yaml:"callers"`

	// Mode is SocketMode, parsed.
	Mode os.FileMode `yaml:"-"`
}

// GitHub says where GitHub's API is.
type GitHub struct {
	// APIURL is the REST API's base URL. Default https://api.github.com.
	APIURL string `yaml:"api_url"`
}

// App is a GitHub App the broker creates tokens for.
type App struct {
	// ClientID or AppID identifies the App. GitHub recommends the client ID.
	ClientID string `yaml:"client_id"`
	AppID    int64  `yaml:"app_id"`
	// PrivateKeyFile is the App's private key, as GitHub generates it (PEM).
	PrivateKeyFile string `yaml:"private_key_file"`

	// Issuer is ClientID, or AppID as a string: the JWT's "iss" claim.
	Issuer string `yaml:"-"`
	// Key is PrivateKeyFile, parsed.
	Key *rsa.PrivateKey `yaml:"-"`
}

// Caller is one client of the proxy, such as a VM or a container. A request
// belongs to a caller when it comes from one of the caller's sources and, if
// the caller has a token, carries that token.
type Caller struct {
	// Sources are the IP addresses or CIDR ranges the caller connects from.
	Sources []string `yaml:"sources"`
	// TokenFile holds a placeholder the caller sends in its Authorization
	// header instead of a real token.
	TokenFile string `yaml:"token_file"`
	// DefaultOwner picks the grant for requests that name no repository, such
	// as GraphQL requests whose owner the broker can't tell, when the caller
	// has grants for several owners.
	DefaultOwner string   `yaml:"default_owner"`
	Grants       []*Grant `yaml:"grants"`

	// Prefixes is Sources, parsed.
	Prefixes []netip.Prefix `yaml:"-"`
	// Token is TokenFile's contents.
	Token string `yaml:"-"`
}

// Grant is what a caller may do in one user account or organization.
type Grant struct {
	// App names the App, from apps, that is installed on Owner.
	App string `yaml:"app"`
	// Owner is the user or organization that owns the repositories. The
	// broker looks up the App's installation on Owner, so a grant can't name
	// another account's installation.
	Owner string `yaml:"owner"`
	// Repositories the caller's tokens cover, by name, without the owner.
	Repositories []string `yaml:"repositories"`
	// Permissions the caller's tokens carry, such as contents: write. They
	// can only narrow the permissions the App itself has.
	Permissions map[string]string `yaml:"permissions"`
}

var (
	// GitHub user and organization names: letters, digits and hyphens, at
	// most 39 characters, starting with a letter or digit.
	ownerName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]{0,38}$`)
	// GitHub repository names.
	repoName = regexp.MustCompile(`^[A-Za-z0-9._-]{1,100}$`)
	// Installation token permission names, such as pull_requests.
	permissionName = regexp.MustCompile(`^[a-z][a-z_]{0,63}$`)

	permissionLevels = []string{"read", "write", "admin"}
)

// ValidOwner reports whether name can be a GitHub user or organization.
func ValidOwner(name string) bool {
	return ownerName.MatchString(name)
}

// ValidRepo reports whether name can be a GitHub repository.
func ValidRepo(name string) bool {
	return name != "." && name != ".." && repoName.MatchString(name)
}

// Load reads and checks the configuration file at path. Relative paths in it
// are relative to the file's directory.
func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	cfg, err := Parse(data, filepath.Dir(path))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return cfg, nil
}

// Parse checks a configuration and reads the files it names. Relative paths
// are relative to baseDir.
func Parse(data []byte, baseDir string) (*Config, error) {
	var cfg Config
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&cfg); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, errors.New("the configuration is empty")
		}
		return nil, err
	}
	// A second document would be silently ignored, which hides edits that
	// were meant to take effect.
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return nil, errors.New("the configuration must be a single YAML document")
	}
	if err := cfg.resolve(baseDir); err != nil {
		return nil, err
	}
	return &cfg, nil
}

func (c *Config) resolve(baseDir string) error {
	if c.Listen == "" {
		return errors.New("listen: required")
	}
	if !filepath.IsAbs(c.Listen) {
		return fmt.Errorf("listen: %q is not an absolute path", c.Listen)
	}
	mode := c.SocketMode
	if mode == "" {
		mode = "0660"
	}
	m, err := strconv.ParseUint(mode, 8, 32)
	if err != nil || m > 0o777 {
		return fmt.Errorf("socket_mode: %q is not an octal file mode", c.SocketMode)
	}
	c.Mode = os.FileMode(m)

	if c.GitHub.APIURL == "" {
		c.GitHub.APIURL = DefaultAPIURL
	}
	u, err := url.Parse(c.GitHub.APIURL)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return fmt.Errorf("github.api_url: %q is not an https URL", c.GitHub.APIURL)
	}
	c.GitHub.APIURL = strings.TrimSuffix(c.GitHub.APIURL, "/")

	if len(c.Apps) == 0 {
		return errors.New("apps: at least one App is required")
	}
	for _, name := range slices.Sorted(maps.Keys(c.Apps)) {
		if err := c.Apps[name].resolve(baseDir); err != nil {
			return fmt.Errorf("apps.%s: %w", name, err)
		}
	}

	if len(c.Callers) == 0 {
		return errors.New("callers: at least one caller is required")
	}
	names := slices.Sorted(maps.Keys(c.Callers))
	tokens := map[string]string{}
	for _, name := range names {
		caller := c.Callers[name]
		if err := caller.resolve(baseDir, c.Apps); err != nil {
			return fmt.Errorf("callers.%s: %w", name, err)
		}
		if caller.Token == "" {
			continue
		}
		if other, ok := tokens[caller.Token]; ok {
			return fmt.Errorf("callers %s and %s have the same token", other, name)
		}
		tokens[caller.Token] = name
	}
	// A request from an address that two token-less callers share would
	// belong to both. Callers with tokens are told apart by their tokens.
	for i, a := range names {
		for _, b := range names[i+1:] {
			ca, cb := c.Callers[a], c.Callers[b]
			if ca.Token != "" || cb.Token != "" {
				continue
			}
			if overlap(ca.Prefixes, cb.Prefixes) {
				return fmt.Errorf("callers %s and %s both match some addresses: separate their sources or give one of them a token_file", a, b)
			}
		}
	}
	return nil
}

func (a *App) resolve(baseDir string) error {
	if a == nil {
		return errors.New("empty")
	}
	switch {
	case a.ClientID != "" && a.AppID != 0:
		return errors.New("set client_id or app_id, not both")
	case a.ClientID != "":
		a.Issuer = a.ClientID
	case a.AppID > 0:
		a.Issuer = strconv.FormatInt(a.AppID, 10)
	default:
		return errors.New("client_id or app_id is required")
	}
	if a.PrivateKeyFile == "" {
		return errors.New("private_key_file: required")
	}
	key, err := loadKey(resolvePath(baseDir, a.PrivateKeyFile))
	if err != nil {
		return fmt.Errorf("private_key_file: %w", err)
	}
	a.Key = key
	return nil
}

func (c *Caller) resolve(baseDir string, apps map[string]*App) error {
	if c == nil {
		return errors.New("empty")
	}
	for _, s := range c.Sources {
		p, err := parseSource(s)
		if err != nil {
			return fmt.Errorf("sources: %w", err)
		}
		c.Prefixes = append(c.Prefixes, p)
	}
	if c.TokenFile != "" {
		data, err := os.ReadFile(resolvePath(baseDir, c.TokenFile))
		if err != nil {
			return fmt.Errorf("token_file: %w", err)
		}
		token := strings.TrimSpace(string(data))
		if len(token) < MinTokenLength || strings.ContainsAny(token, " \t\r\n:") {
			return fmt.Errorf("token_file: the token must be at least %d characters, with no spaces or colons", MinTokenLength)
		}
		c.Token = token
	}
	if len(c.Prefixes) == 0 && c.Token == "" {
		return errors.New("sources or token_file is required")
	}

	if len(c.Grants) == 0 {
		return errors.New("grants: at least one grant is required")
	}
	owners := map[string]bool{}
	for i, g := range c.Grants {
		if err := g.check(apps); err != nil {
			return fmt.Errorf("grants[%d]: %w", i, err)
		}
		owner := strings.ToLower(g.Owner)
		if owners[owner] {
			return fmt.Errorf("grants[%d]: owner %s already has a grant", i, g.Owner)
		}
		owners[owner] = true
	}
	if c.DefaultOwner != "" && !owners[strings.ToLower(c.DefaultOwner)] {
		return fmt.Errorf("default_owner: %s has no grant", c.DefaultOwner)
	}
	return nil
}

func (g *Grant) check(apps map[string]*App) error {
	if g == nil {
		return errors.New("empty")
	}
	if _, ok := apps[g.App]; !ok {
		return fmt.Errorf("app: %q is not in apps", g.App)
	}
	if !ValidOwner(g.Owner) {
		return fmt.Errorf("owner: %q is not a GitHub user or organization name", g.Owner)
	}
	if len(g.Repositories) == 0 {
		return errors.New("repositories: at least one repository is required")
	}
	seen := map[string]bool{}
	for _, r := range g.Repositories {
		if !ValidRepo(r) {
			return fmt.Errorf("repositories: %q is not a repository name; leave out the owner", r)
		}
		if seen[strings.ToLower(r)] {
			return fmt.Errorf("repositories: %s is listed twice", r)
		}
		seen[strings.ToLower(r)] = true
	}
	if len(g.Permissions) == 0 {
		return errors.New("permissions: at least one permission is required")
	}
	for _, name := range slices.Sorted(maps.Keys(g.Permissions)) {
		if !permissionName.MatchString(name) {
			return fmt.Errorf("permissions: %q is not a permission name", name)
		}
		if !slices.Contains(permissionLevels, g.Permissions[name]) {
			return fmt.Errorf("permissions.%s: %q is not read, write or admin", name, g.Permissions[name])
		}
	}
	return nil
}

func parseSource(s string) (netip.Prefix, error) {
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return netip.Prefix{}, fmt.Errorf("%q is not an IP address or CIDR range", s)
		}
		if p != p.Masked() {
			return netip.Prefix{}, fmt.Errorf("%q has host bits set; did you mean %s?", s, p.Masked())
		}
		if p.Addr().Is4In6() {
			return netip.Prefix{}, fmt.Errorf("%q is an IPv4-mapped range; write it as IPv4", s)
		}
		return p, nil
	}
	addr, err := netip.ParseAddr(s)
	if err != nil || addr.Zone() != "" {
		return netip.Prefix{}, fmt.Errorf("%q is not an IP address or CIDR range", s)
	}
	addr = addr.Unmap()
	return netip.PrefixFrom(addr, addr.BitLen()), nil
}

func overlap(a, b []netip.Prefix) bool {
	for _, p := range a {
		for _, q := range b {
			if p.Overlaps(q) {
				return true
			}
		}
	}
	return false
}

func loadKey(path string) (*rsa.PrivateKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, errors.New("not a PEM file")
	}
	switch block.Type {
	case "RSA PRIVATE KEY":
		return x509.ParsePKCS1PrivateKey(block.Bytes)
	case "PRIVATE KEY":
		key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, err
		}
		rsaKey, ok := key.(*rsa.PrivateKey)
		if !ok {
			return nil, errors.New("not an RSA key")
		}
		return rsaKey, nil
	default:
		return nil, fmt.Errorf("unexpected PEM block %q", block.Type)
	}
}

func resolvePath(baseDir, path string) string {
	if filepath.IsAbs(path) {
		return path
	}
	return filepath.Join(baseDir, path)
}
