package broker

import (
	"net"
	"strings"

	"github.com/ozen/github-app-broker/internal/config"
)

// pathStyle says how a host's URL paths name a repository.
type pathStyle int

const (
	// webPaths start with the repository: /OWNER/REPO[.git]/...
	webPaths pathStyle = iota
	// apiPaths name it under /repos: /repos/OWNER/REPO/...
	apiPaths
)

type githubHost struct {
	paths pathStyle
	// basic sends the token as HTTP Basic auth, which git expects.
	basic bool
}

// githubHosts are the hosts the broker adds tokens for. It leaves requests to
// any other host alone.
var githubHosts = map[string]githubHost{
	"github.com":         {paths: webPaths, basic: true},
	"api.github.com":     {paths: apiPaths},
	"uploads.github.com": {paths: apiPaths},
}

// lookupHost returns the GitHub host a request's Host header names, if any.
func lookupHost(host string) (githubHost, bool) {
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	h, ok := githubHosts[strings.TrimSuffix(strings.ToLower(host), ".")]
	return h, ok
}

type targetKind int

const (
	// noTarget is a request that no grant covers, such as a malformed path
	// or a github.com page outside any repository.
	noTarget targetKind = iota
	// repoTarget names one repository.
	repoTarget
	// accountTarget is an API request that names no repository, such as
	// GraphQL. It gets the caller's default grant.
	accountTarget
)

type target struct {
	kind  targetKind
	owner string
	repo  string
}

// parseTarget finds the repository an escaped URL path names. Names that
// aren't valid GitHub names, including percent-encoded ones, name nothing.
func parseTarget(style pathStyle, escapedPath string) target {
	segs := strings.Split(strings.TrimPrefix(escapedPath, "/"), "/")
	switch style {
	case webPaths:
		if len(segs) < 2 {
			return target{}
		}
		return repository(segs[0], strings.TrimSuffix(segs[1], ".git"))
	case apiPaths:
		if segs[0] != "repos" {
			return target{kind: accountTarget}
		}
		if len(segs) < 3 {
			return target{}
		}
		return repository(segs[1], segs[2])
	}
	return target{}
}

func repository(owner, repo string) target {
	if !config.ValidOwner(owner) || !config.ValidRepo(repo) {
		return target{}
	}
	return target{kind: repoTarget, owner: owner, repo: repo}
}

func (t target) String() string {
	switch t.kind {
	case repoTarget:
		return t.owner + "/" + t.repo
	case accountTarget:
		return "(no repository)"
	}
	return "(none)"
}
