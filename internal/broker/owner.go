package broker

import (
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"

	"github.com/ozen/github-app-broker/internal/config"
)

// pickGrant returns the grant for a request that names no repository, from
// the owners it names, all of which have a grant: the only one's grant, or
// the default grant when it names none. A request naming several is
// rejected, since no token covers them all. Owners without a grant don't
// count, as GitHub shows their public repositories to any token.
func pickGrant(c *caller, owners map[string]bool, ann map[string]string) (*grant, *Decision) {
	switch len(owners) {
	case 0:
		ann["owner_from"] = "default"
		return c.defaultGrant, nil
	case 1:
		ann["owner_from"] = "request"
		for owner := range owners {
			return c.grantForOwner(owner), nil
		}
	}
	list := strings.Join(slices.Sorted(maps.Keys(owners)), ", ")
	ann["owners"] = list
	d := reject(http.StatusBadRequest, "several_owners", ann, fmt.Sprintf(
		"github-app-broker: this request names repositories of several owners (%s); a token covers one owner, so send a request per owner", list))
	return nil, &d
}

// restGrant picks the grant for an API request that names no repository but
// may name an owner: in its path, as /orgs/OWNER/... and /users/OWNER/... do,
// or in a search's repo:OWNER/NAME, org:, user: and owner: qualifiers, as
// gh search sends them to /search/issues and the like.
func restGrant(c *caller, target string, ann map[string]string) (*grant, *Decision) {
	if len(c.grants) == 1 {
		return c.grants[0], nil
	}
	owners := map[string]bool{}
	add := func(owner string) {
		owner = strings.ToLower(owner)
		if config.ValidOwner(owner) && c.grantForOwner(owner) != nil {
			owners[owner] = true
		}
	}
	if u, ok := requestURL(target); ok {
		if segs, ok := pathSegments(u.EscapedPath()); ok {
			switch strings.ToLower(segs[0]) {
			case "orgs", "users":
				if len(segs) > 1 {
					add(segs[1])
				}
			case "search":
				for _, q := range u.Query()["q"] {
					for _, owner := range searchOwners(q) {
						add(owner)
					}
				}
			}
		}
	}
	return pickGrant(c, owners, ann)
}
