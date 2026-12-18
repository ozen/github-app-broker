package broker

import "testing"

func TestParseTarget(t *testing.T) {
	repo := func(owner, name string) target { return target{repoTarget, owner, name} }
	account := target{kind: accountTarget}
	cases := []struct {
		style pathStyle
		path  string
		want  target
	}{
		{webPaths, "/ozen/sidepulse.git/info/refs", repo("ozen", "sidepulse")},
		{webPaths, "/ozen/sidepulse.git/git-receive-pack", repo("ozen", "sidepulse")},
		{webPaths, "/ozen/sidepulse.GIT/info/refs", repo("ozen", "sidepulse")},
		{webPaths, "/ozen/sidepulse/archive/refs/heads/main.tar.gz", repo("ozen", "sidepulse")},
		{webPaths, "/ozen/sidepulse", repo("ozen", "sidepulse")},
		{webPaths, "/ozen/sidepulse/", repo("ozen", "sidepulse")},
		{webPaths, "/oz%65n/side%70ulse.git/info/refs", repo("ozen", "sidepulse")},
		{webPaths, "/", target{}},
		{webPaths, "/login", target{}},
		{webPaths, "/ozen%2Fx/sidepulse", target{}},
		{webPaths, "/ozen%5Cx/sidepulse", target{}},
		{webPaths, "/ozen/..", target{}},
		{webPaths, "//ozen/sidepulse", target{}},
		{webPaths, "/ozen/sidepulse%zz", target{}},
		{apiPaths, "/repos/ozen/sidepulse/pulls", repo("ozen", "sidepulse")},
		{apiPaths, "/repos/ozen/sidepulse", repo("ozen", "sidepulse")},
		{apiPaths, "/%72epos/ozen/sidepulse", repo("ozen", "sidepulse")},
		{apiPaths, "/Repos/ozen/sidepulse", repo("ozen", "sidepulse")},
		{apiPaths, "/repos/ozen", target{}},
		{apiPaths, "/repos/oz_en/sidepulse", target{}},
		{apiPaths, "//repos/ozen/sidepulse", target{}},
		{apiPaths, "/repos//ozen/sidepulse", target{}},
		{apiPaths, "/./repos/ozen/sidepulse", target{}},
		{apiPaths, "/graphql", account},
		{apiPaths, "/user", account},
		{apiPaths, "/", account},
		{apiPaths, "//", target{}},
		{apiPaths, "///", target{}},
		{apiPaths, "/graphql/", account},
		{apiPaths, "//graphql", target{}},
		{apiPaths, "graphql", target{}},
	}
	for _, tc := range cases {
		if got := parseTarget(tc.style, tc.path); got != tc.want {
			t.Errorf("parseTarget(%d, %q) = %+v, want %+v", tc.style, tc.path, got, tc.want)
		}
	}
}

func TestLookupHost(t *testing.T) {
	cases := []struct {
		host  string
		found bool
		name  string
		basic bool
	}{
		{"github.com", true, "github.com", true},
		{"GitHub.com:443", true, "github.com", true},
		{"github.com.", true, "github.com", true},
		{"api.github.com", true, "api.github.com", false},
		{"uploads.github.com", true, "uploads.github.com", false},
		{"raw.githubusercontent.com", false, "raw.githubusercontent.com", false},
		{"github.com.evil.example", false, "github.com.evil.example", false},
	}
	for _, tc := range cases {
		h, name, ok := lookupHost(tc.host)
		if ok != tc.found || name != tc.name || h.basic != tc.basic {
			t.Errorf("lookupHost(%q) = %+v, %q, %v; want found %v, name %q, basic %v", tc.host, h, name, ok, tc.found, tc.name, tc.basic)
		}
	}
}
