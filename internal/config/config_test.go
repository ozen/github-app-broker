package config

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

var (
	keyOnce sync.Once
	testKey *rsa.PrivateKey
)

func key(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	keyOnce.Do(func() {
		k, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			panic(err)
		}
		testKey = k
	})
	return testKey
}

// writeFiles writes the files a configuration refers to into a new directory.
func writeFiles(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	pkcs1 := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key(t))})
	der, err := x509.MarshalPKCS8PrivateKey(key(t))
	if err != nil {
		t.Fatal(err)
	}
	pkcs8 := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	files := map[string]string{
		"app.pem":       string(pkcs1),
		"app-pkcs8.pem": string(pkcs8),
		"not-a-key.pem": "hello\n",
		"dev2.token":    "placeholder-for-dev2-0123456789\n",
		"other.token":   "placeholder-for-dev3-0123456789",
		"short.token":   "too-short",
	}
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

const validConfig = `
listen: /run/github-app-broker/broker.sock
apps:
  agents:
    client_id: Iv23liExample
    private_key_file: app.pem
callers:
  dev1:
    sources: [10.20.30.11, 10.20.31.0/24]
    grants:
      - app: agents
        owner: ozen
        repositories: [sidepulse, devtools]
        permissions:
          contents: write
          pull_requests: write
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

func TestParseValid(t *testing.T) {
	dir := writeFiles(t)
	cfg, err := Parse([]byte(validConfig), dir)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Mode != 0o660 {
		t.Errorf("Mode = %o, want 660", cfg.Mode)
	}
	if cfg.GitHub.APIURL != DefaultAPIURL {
		t.Errorf("APIURL = %q, want %q", cfg.GitHub.APIURL, DefaultAPIURL)
	}
	app := cfg.Apps["agents"]
	if app.Issuer != "Iv23liExample" || app.Key == nil || !app.Key.Equal(key(t)) {
		t.Errorf("app = %+v, want the client ID as issuer and the test key", app)
	}
	want := []netip.Prefix{netip.MustParsePrefix("10.20.30.11/32"), netip.MustParsePrefix("10.20.31.0/24")}
	if got := cfg.Callers["dev1"].Prefixes; len(got) != 2 || got[0] != want[0] || got[1] != want[1] {
		t.Errorf("dev1 prefixes = %v, want %v", got, want)
	}
	if got := cfg.Callers["dev2"].Token; got != "placeholder-for-dev2-0123456789" {
		t.Errorf("dev2 token = %q, want the file's contents without the newline", got)
	}
}

func TestParseAppID(t *testing.T) {
	dir := writeFiles(t)
	conf := strings.Replace(validConfig, "client_id: Iv23liExample", "app_id: 12345", 1)
	conf = strings.Replace(conf, "app.pem", "app-pkcs8.pem", 1)
	cfg, err := Parse([]byte(conf), dir)
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg.Apps["agents"].Issuer; got != "12345" {
		t.Errorf("Issuer = %q, want the App ID", got)
	}
}

func TestLoadResolvesPathsFromTheFilesDirectory(t *testing.T) {
	dir := writeFiles(t)
	path := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(path, []byte(validConfig), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err != nil {
		t.Fatal(err)
	}
}

func TestParseInvalid(t *testing.T) {
	cases := []struct {
		name    string
		old     string // replaced in validConfig
		new     string
		wantErr string
	}{
		{"empty", validConfig, "", "empty"},
		{"unknown field", "listen:", "listne:", "field listne not found"},
		{"no listen", "listen: /run/github-app-broker/broker.sock", "", "listen: required"},
		{"relative listen", "listen: /run/", "listen: run/", "not an absolute path"},
		{"bad socket mode", "listen: /run/github-app-broker/broker.sock", "listen: /run/x.sock\nsocket_mode: \"999\"", "socket_mode"},
		{"plain http API", "apps:", "github: {api_url: \"http://api.github.com\"}\napps:", "not an https URL"},
		{"client and app ID", "client_id: Iv23liExample", "client_id: Iv23liExample\n    app_id: 1", "not both"},
		{"no App ID", "client_id: Iv23liExample", "", "client_id or app_id is required"},
		{"missing key", "app.pem", "missing.pem", "private_key_file"},
		{"not a key", "app.pem", "not-a-key.pem", "not a PEM file"},
		{"caller without sources or token", "sources: [10.20.30.11, 10.20.31.0/24]", "", "sources or token_file is required"},
		{"bad source", "10.20.30.11,", "10.20.30.300,", "not an IP address"},
		{"host bits", "10.20.31.0/24", "10.20.31.5/24", "host bits"},
		{"short token", "dev2.token", "short.token", "at least 24 characters"},
		{"missing token file", "dev2.token", "missing.token", "token_file"},
		{"no grants", "    grants:\n      - app: agents\n        owner: ozen\n        repositories: [sidepulse, devtools]\n        permissions:\n          contents: write\n          pull_requests: write\n", "    grants: []\n", "at least one grant"},
		{"unknown app", "      - app: agents\n        owner: ozen\n        repositories: [sidepulse, devtools]", "      - app: other\n        owner: ozen\n        repositories: [sidepulse, devtools]", `app: "other" is not in apps`},
		{"bad owner", "owner: ozen\n        repositories: [sidepulse, devtools]", "owner: -ozen\n        repositories: [sidepulse, devtools]", "not a GitHub user or organization name"},
		{"owner twice", "        owner: ozen-org", "        owner: OZEN", "already has a grant"},
		{"no repositories", "repositories: [sidepulse, devtools]", "repositories: []", "at least one repository"},
		{"owner in repository", "[sidepulse, devtools]", "[ozen/sidepulse]", "leave out the owner"},
		{"repository twice", "[sidepulse, devtools]", "[sidepulse, SidePulse]", "listed twice"},
		{"no permissions", "permissions: {contents: read}", "permissions: {}", "at least one permission"},
		{"bad permission level", "permissions: {contents: read}", "permissions: {contents: all}", "not read, write or admin"},
		{"bad permission name", "permissions: {contents: read}", "permissions: {Contents: read}", "not a permission name"},
		{"default owner without grant", "default_owner: ozen-org", "default_owner: elsewhere", "has no grant"},
		{"second document", validConfig, validConfig + "---\nlisten: /run/other.sock\n", "a single YAML document"},
		{"installation ID", "        repositories: [api]", "        installation_id: 42\n        repositories: [api]", "field installation_id not found"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			conf := strings.Replace(validConfig, tc.old, tc.new, 1)
			if conf == validConfig && tc.old != tc.new {
				t.Fatalf("the test's old text %q isn't in the configuration", tc.old)
			}
			_, err := Parse([]byte(conf), writeFiles(t))
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("err = %v, want one containing %q", err, tc.wantErr)
			}
		})
	}
}

func TestParseCallersSharingAddresses(t *testing.T) {
	dir := writeFiles(t)
	grant := `
    grants:
      - app: agents
        owner: ozen
        repositories: [sidepulse]
        permissions: {contents: read}`
	base := "listen: /run/b.sock\napps:\n  agents:\n    client_id: Iv23liExample\n    private_key_file: app.pem\ncallers:\n"
	cases := []struct {
		name    string
		callers string
		wantErr string
	}{
		{"overlapping sources", "  a:\n    sources: [10.0.0.0/24]" + grant + "\n  b:\n    sources: [10.0.0.7]" + grant, "callers a and b both match"},
		{"same token", "  a:\n    token_file: dev2.token" + grant + "\n  b:\n    token_file: dev2.token" + grant, "callers a and b have the same token"},
		{"overlap told apart by tokens", "  a:\n    sources: [10.0.0.0/24]\n    token_file: dev2.token" + grant + "\n  b:\n    sources: [10.0.0.7]\n    token_file: other.token" + grant, ""},
		{"separate sources", "  a:\n    sources: [10.0.0.0/25]" + grant + "\n  b:\n    sources: [10.0.0.128/25]" + grant, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Parse([]byte(base+tc.callers), dir)
			if tc.wantErr == "" {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("err = %v, want one containing %q", err, tc.wantErr)
			}
		})
	}
}

func TestValidNames(t *testing.T) {
	for _, name := range []string{"ozen", "ozen-org", "A1"} {
		if !ValidOwner(name) {
			t.Errorf("ValidOwner(%q) = false", name)
		}
	}
	for _, name := range []string{"", "-ozen", "oz_en", "oz/en", strings.Repeat("a", 40)} {
		if ValidOwner(name) {
			t.Errorf("ValidOwner(%q) = true", name)
		}
	}
	for _, name := range []string{"sidepulse", "my.repo", "a_b-c", ".github"} {
		if !ValidRepo(name) {
			t.Errorf("ValidRepo(%q) = false", name)
		}
	}
	for _, name := range []string{"", ".", "..", "a/b", "a%2Fb", strings.Repeat("a", 101)} {
		if ValidRepo(name) {
			t.Errorf("ValidRepo(%q) = true", name)
		}
	}
}
