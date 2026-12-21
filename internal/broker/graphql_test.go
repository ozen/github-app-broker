package broker

import (
	"maps"
	"slices"
	"strings"
	"testing"
)

func TestParseGraphQL(t *testing.T) {
	cases := []struct {
		name   string
		body   string
		owners []string
		ids    []string
	}{
		{
			name:   "gh pr view: owner in the variables",
			body:   `{"query":"query PullRequestByNumber($owner: String!, $repo: String!, $pr_number: Int!) {\n repository(owner: $owner, name: $repo) { pullRequest(number: $pr_number) { id } } }","variables":{"owner":"Qrambo","pr_number":1,"repo":"platform"}}`,
			owners: []string{"qrambo"},
		},
		{
			name: "gh pr create: node IDs in the input",
			body: `{"query":"mutation PullRequestCreate($input: CreatePullRequestInput!) { createPullRequest(input: $input) { pullRequest { url } } }","variables":{"input":{"repositoryId":"R_kgDOTOM3ag","headRepositoryId":"R_kgDOTOM3ag","baseRefName":"main","headRefName":"x","title":"t","body":"owner: ozen, repo:ozen/infra","clientMutationId":"MDEwOlJlcG9zaXRvcnkxMjM="}}}`,
			ids:  []string{"R_kgDOTOM3ag"},
		},
		{
			name: "lists of IDs, and legacy IDs",
			body: `{"query":"mutation($input: AddAssigneesToAssignableInput!) { addAssigneesToAssignable(input: $input) { clientMutationId } }","variables":{"input":{"assignableId":"MDExOlB1bGxSZXF1ZXN0MQ==","assigneeIds":["U_kgDOAAAAAQ","U_kgDOAAAAAg"]}}}`,
			ids:  []string{"MDExOlB1bGxSZXF1ZXN0MQ==", "U_kgDOAAAAAQ", "U_kgDOAAAAAg"},
		},
		{
			name:   "literals in the query",
			body:   `{"query":"{ repository(owner: \"ozen\", name: \"infra\") { id } node(id: \"PR_kwDOUAvWEs8AAAAB\") { id } nodes(ids: [\"I_kwDOA\", \"I_kwDOB\"]) { id } }"}`,
			owners: []string{"ozen"},
			ids:    []string{"PR_kwDOUAvWEs8AAAAB", "I_kwDOA", "I_kwDOB"},
		},
		{
			name: "text inside other strings doesn't count",
			body: `{"query":"mutation { addComment(input: {subjectId: \"I_kwDOA\", body: \"owner: \\\"ozen\\\" repo:ozen/infra node(id: \\\"R_x1234\\\")\"}) { clientMutationId } }"}`,
			ids:  []string{"I_kwDOA"},
		},
		{
			name: "block strings and comments",
			body: `{"query":"# repository(owner: \"ozen\")\nmutation { addComment(input: {body: \"\"\"owner: \"ozen\" \\\"\"\" repository(owner: \"ozen\")\"\"\", subjectId: \"I_kwDOA\"}) { clientMutationId } }"}`,
			ids:  []string{"I_kwDOA"},
		},
		{
			name:   "search qualifiers",
			body:   `{"query":"query($q: String!) { search(query: $q, type: ISSUE, first: 5) { issueCount } other: search(query: \"org:ozen-org is:open\", type: ISSUE, first: 1) { issueCount } }","variables":{"q":"repo:Qrambo/platform is:pr -repo:excluded/repo user:someone author:not-an-owner"}}`,
			owners: []string{"ozen-org", "qrambo", "someone"},
		},
		{
			name:   "variables sent as a string",
			body:   `{"query":"query($owner: String!) { repositoryOwner(login: $owner) { id } }","variables":"{\"owner\":\"ozen\"}"}`,
			owners: []string{"ozen"},
		},
		{
			name:   "createCommitOnBranch: git object IDs aren't node IDs",
			body:   `{"query":"mutation($input: CreateCommitOnBranchInput!) { createCommitOnBranch(input: $input) { clientMutationId } }","variables":{"input":{"expectedHeadOid":"0123456789abcdef0123456789abcdef01234567","branch":{"repositoryNameWithOwner":"Ozen/infra","branchName":"main"},"fileId":"a b"}}}`,
			owners: []string{"ozen"},
		},
		{
			name: "variable definitions and aliases aren't values",
			body: `{"query":"query($owner: String!) { owner: viewer { login } }"}`,
		},
		{
			name:   "variables named apart from the arguments they're passed as",
			body:   `{"query":"query($_0_owner:String! $_0_name:String!){ repository(owner:$_0_owner name:$_0_name){ id } }","variables":{"_0_owner":"Qrambo","_0_name":"platform"}}`,
			owners: []string{"qrambo"},
		},
		{
			name:   "variables passed as input fields, in lists and as search queries",
			body:   `{"query":"query($a: ID!, $b: [ID!]!, $c: String!, $d: String!, $e: String!) { node(id: $a) { id } nodes(ids: [\"I_kwDOA\", $a, \"I_kwDOB\"]) { id } more: nodes(ids: $b) { id } search(query: $c, type: ISSUE, first: 1) { issueCount } createCommitOnBranch(input: {branch: {repositoryNameWithOwner: $d}}) { clientMutationId } x: repositoryOwner(login: $e) { id } y: repository(owner: $e, name: \"n\") { id } }","variables":{"a":"PR_kwDOUAvWEs8AAAAB","b":["U_kgDOAAAAAQ"],"c":"org:ozen-org","d":"Ozen/infra","e":"someone"}}`,
			owners: []string{"ozen", "ozen-org", "someone"},
			ids:    []string{"PR_kwDOUAvWEs8AAAAB", "U_kgDOAAAAAQ", "I_kwDOA", "I_kwDOB"},
		},
		{
			name: "a variable the query doesn't pass names nothing by its value",
			body: `{"query":"query($_0_owner: String!) { viewer { login } }","variables":{"_0_owner":"qrambo"}}`,
		},
		{
			name:   "variables the request doesn't send take their defaults",
			body:   `{"query":"query($o: String! = \"Qrambo\", $ids: [ID!]! = [\"I_kwDOA\", \"I_kwDOB\"], $q: String = \"org:ozen-org\" @deprecated, $n: Int = 5) { repository(owner: $o, name: \"platform\") { id } nodes(ids: $ids) { id } search(query: $q, type: ISSUE, first: $n) { issueCount } }"}`,
			owners: []string{"ozen-org", "qrambo"},
			ids:    []string{"I_kwDOA", "I_kwDOB"},
		},
		{
			name:   "a sent value overrides the default, even null",
			body:   `{"query":"query($o: String = \"ozen\", $p: String = \"ozen-org\") { a: repository(owner: $o, name: \"x\") { id } b: repository(owner: $p, name: \"y\") { id } }","variables":{"o":"qrambo","p":null}}`,
			owners: []string{"qrambo"},
		},
		{
			name:   "defaults in several operations all count",
			body:   `{"query":"query A($o: String = \"ozen\") { repository(owner: $o, name: \"x\") { id } } query B($o: String = \"qrambo\") { repository(owner: $o, name: \"y\") { id } }","operationName":"A"}`,
			owners: []string{"ozen", "qrambo"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			refs, ok := parseGraphQL([]byte(tc.body))
			if !ok {
				t.Fatal("not read as a GraphQL request")
			}
			if owners := slices.Sorted(maps.Keys(refs.owners)); !slices.Equal(owners, tc.owners) {
				t.Errorf("owners = %q, want %q", owners, tc.owners)
			}
			if !slices.Equal(refs.ids, tc.ids) {
				t.Errorf("ids = %q, want %q", refs.ids, tc.ids)
			}
		})
	}
}

func TestParseGraphQLRefusesOtherBodies(t *testing.T) {
	for _, body := range []string{``, `not json`, `[{"query":"{viewer{login}}"}]`, `{"query":5}`} {
		if _, ok := parseGraphQL([]byte(body)); ok {
			t.Errorf("%q read as a GraphQL request", body)
		}
	}
	// An unterminated string ends what is read from the query, not the
	// variables.
	refs, ok := parseGraphQL([]byte(`{"query":"{ repository(owner: \"ozen) { id } }","variables":{"owner":"qrambo"}}`))
	if !ok || !slices.Equal(slices.Sorted(maps.Keys(refs.owners)), []string{"qrambo"}) {
		t.Errorf("refs = %v, %v; want the variables' owner only", refs, ok)
	}
}

func TestParseGraphQLLimitsDepth(t *testing.T) {
	deep := strings.Repeat(`{"a":`, maxVariableDepth+5) + `{"owner":"ozen"}` + strings.Repeat(`}`, maxVariableDepth+5)
	refs, ok := parseGraphQL([]byte(`{"query":"{viewer{login}}","variables":` + deep + `}`))
	if !ok || len(refs.owners) != 0 {
		t.Errorf("refs = %v, %v; want nothing read below the depth limit", refs, ok)
	}
}

func TestIsGraphQL(t *testing.T) {
	cases := []struct {
		host, method, target string
		want                 bool
	}{
		{"api.github.com", "POST", "/graphql", true},
		{"api.github.com", "POST", "https://api.github.com/graphql", true},
		{"api.github.com", "POST", "/%67raphql", true},
		{"api.github.com", "POST", "/graphql?x=1", true},
		{"api.github.com", "GET", "/graphql", false},
		{"api.github.com", "post", "/graphql", false},
		{"api.github.com", "POST", "/graphql/", false},
		{"api.github.com", "POST", "/GraphQL", false},
		{"api.github.com", "POST", "//graphql", false},
		{"github.com", "POST", "/graphql", false},
		{"uploads.github.com", "POST", "/graphql", false},
	}
	for _, tc := range cases {
		if got := isGraphQL(tc.host, tc.method, tc.target); got != tc.want {
			t.Errorf("isGraphQL(%s, %s, %s) = %v, want %v", tc.host, tc.method, tc.target, got, tc.want)
		}
	}
}

func TestLooksLikeNodeID(t *testing.T) {
	for s, want := range map[string]bool{
		"R_kgDOTOM3ag":             true,
		"PR_kwDOUAvWEs8AAAABC":     true,
		"MDEwOlJlcG9zaXRvcnkxMjM=": true,
		"abc":                      false,
		"has space":                false,
		"0123456789abcdef0123456789abcdef01234567": false,
		"0123456789ABCDEF0123456789abcdef01234567": true,
		strings.Repeat("a", 129):                   false,
	} {
		if got := looksLikeNodeID(s); got != want {
			t.Errorf("looksLikeNodeID(%q) = %v, want %v", s, got, want)
		}
	}
}
