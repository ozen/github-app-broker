package broker

import "testing"

func TestParseTarget(t *testing.T) {
	cases := []struct {
		style pathStyle
		path  string
		want  target
	}{
		{webPaths, "/ozen/sidepulse.git/info/refs", target{repoTarget, "ozen", "sidepulse"}},
		{webPaths, "/ozen/sidepulse.git/git-receive-pack", target{repoTarget, "ozen", "sidepulse"}},
		{webPaths, "/ozen/sidepulse/archive/refs/heads/main.tar.gz", target{repoTarget, "ozen", "sidepulse"}},
		{webPaths, "/ozen/sidepulse", target{repoTarget, "ozen", "sidepulse"}},
		{webPaths, "/", target{}},
		{webPaths, "/login", target{}},
		{webPaths, "/ozen%2Fx/sidepulse", target{}},
		{webPaths, "/ozen/..", target{}},
		{apiPaths, "/repos/ozen/sidepulse/pulls", target{repoTarget, "ozen", "sidepulse"}},
		{apiPaths, "/repos/ozen/sidepulse", target{repoTarget, "ozen", "sidepulse"}},
		{apiPaths, "/repos/ozen", target{}},
		{apiPaths, "/repos/oz_en/sidepulse", target{}},
		{apiPaths, "/graphql", target{kind: accountTarget}},
		{apiPaths, "/user", target{kind: accountTarget}},
		{apiPaths, "/", target{kind: accountTarget}},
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
		basic bool
	}{
		{"github.com", true, true},
		{"GitHub.com:443", true, true},
		{"github.com.", true, true},
		{"api.github.com", true, false},
		{"uploads.github.com", true, false},
		{"raw.githubusercontent.com", false, false},
		{"github.com.evil.example", false, false},
		{"example.com", false, false},
	}
	for _, tc := range cases {
		h, ok := lookupHost(tc.host)
		if ok != tc.found || h.basic != tc.basic {
			t.Errorf("lookupHost(%q) = %+v, %v; want found %v, basic %v", tc.host, h, ok, tc.found, tc.basic)
		}
	}
}
