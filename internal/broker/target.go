package broker

import (
	"net"
	"net/url"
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

// lookupHost returns the GitHub host a request's Host header names, and its
// canonical name, if it is one.
func lookupHost(host string) (githubHost, string, bool) {
	name := canonicalHost(host)
	h, ok := githubHosts[name]
	return h, name, ok
}

// canonicalHost lowercases a host name and drops its port and trailing dot.
func canonicalHost(host string) string {
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	return strings.TrimSuffix(strings.ToLower(host), ".")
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

// parseTarget finds the repository an escaped URL path names. It decodes the
// path the way a server would, so /%72epos/OWNER/REPO and /Repos/OWNER/REPO
// name the same repository as /repos/OWNER/REPO, and a path that could be read
// more than one way names nothing.
func parseTarget(style pathStyle, escapedPath string) target {
	segs, ok := pathSegments(escapedPath)
	if !ok {
		return target{}
	}
	switch style {
	case webPaths:
		if len(segs) < 2 {
			return target{}
		}
		repo := segs[1]
		if len(repo) > len(".git") && strings.EqualFold(repo[len(repo)-len(".git"):], ".git") {
			repo = repo[:len(repo)-len(".git")]
		}
		return repository(segs[0], repo)
	case apiPaths:
		if !strings.EqualFold(segs[0], "repos") {
			return target{kind: accountTarget}
		}
		if len(segs) < 3 {
			return target{}
		}
		return repository(segs[1], segs[2])
	}
	return target{}
}

// pathSegments splits an escaped path and decodes each segment. It fails on
// invalid escapes, empty segments other than a trailing slash's, dot
// segments, and segments that decode to a slash or backslash. The root path,
// and only it, is one empty segment.
func pathSegments(escapedPath string) ([]string, bool) {
	if escapedPath == "/" {
		return []string{""}, true
	}
	rest, ok := strings.CutPrefix(escapedPath, "/")
	if !ok {
		return nil, false
	}
	segs := strings.Split(strings.TrimSuffix(rest, "/"), "/")
	for i, s := range segs {
		decoded, err := url.PathUnescape(s)
		if err != nil || decoded == "" || decoded == "." || decoded == ".." || strings.ContainsAny(decoded, `/\`) {
			return nil, false
		}
		segs[i] = decoded
	}
	return segs, true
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
