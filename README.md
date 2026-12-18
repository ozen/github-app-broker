# github-app-broker

Short-lived, per-caller GitHub App tokens for
[iron-proxy](https://github.com/paradigmxyz/iron-proxy).

Coding agents, CI jobs and sandboxes need GitHub access, but any token you
give them can be stolen and used elsewhere. With iron-proxy in front of them
and this broker beside it, they hold no GitHub credential at all. The broker
keeps a GitHub App's private key, works out which caller sent each request,
and adds a one-hour installation token that covers only that caller's
repositories and permissions. GitHub sees the App's bot as the author of
commits, pull requests and comments.

It plugs into iron-proxy's `grpc` transform, so iron-proxy runs unmodified.
It is not part of iron-proxy or affiliated with its authors.

```text
 caller (VM, container)              host
┌──────────────────────┐   TLS   ┌──────────────────────────────────────┐
│ git, gh, curl        ├────────►│ iron-proxy                           │
│ no GitHub credential │         │  allowlist: GitHub hosts             │
└──────────────────────┘         │  grpc ──────── Unix socket ───┐      │
                                 ├───────────────────────────────▼──────┤
                                 │ github-app-broker                    │
                                 │  callers and grants (config file)    │
                                 │  App private key, token cache        │
                                 └──────────────┬───────────────────────┘
                                                │ creates tokens
                                                ▼
                                          api.github.com
```

## How a request is handled

iron-proxy terminates TLS, then sends the broker each request's method, URL,
headers and client address. It doesn't send the body, so large pushes stream
through untouched. The broker:

1. **Finds the caller.** A caller is recognized by the addresses it connects
   from, by a placeholder token it sends in its `Authorization` header, or by
   both. A request that matches no caller, or more than one, is rejected
   with 403.
2. **Finds the repository** from the URL: `github.com/OWNER/REPO[.git]/...`,
   or `api.github.com/repos/OWNER/REPO/...` and the same on
   `uploads.github.com`. It decodes the path as a server would, so encoded
   or differently cased forms name the same repository, and a path that could
   be read more than one way, such as `//repos/...`, names none.
3. **Picks a grant.** For a repository in one of the caller's grants, it
   replaces the request's `Authorization` and `Cookie` headers with that
   grant's token: HTTP Basic for git on `github.com`, `Bearer` for the API.
   For API requests that name no repository, such as GraphQL, it uses the
   caller's only grant, or its `default_owner`'s.
4. **Removes credentials otherwise.** A repository outside the grants is
   forwarded without `Authorization` and `Cookie` headers, so public
   repositories still work and private ones return 404.

A token goes only into a request that reached iron-proxy over TLS for the
same host. iron-proxy forwards a plain-HTTP request unencrypted, so such a
request is forwarded without credentials, and GitHub redirects it to HTTPS.
Requests to other hosts, and the CONNECT requests that open iron-proxy's
tunnels, are left alone. A request with no headers but credentials is
rejected with 400: iron-proxy keeps a request's original headers when the
broker returns none, so they can't all be removed.

Tokens are created on first use, cached, and replaced 10 minutes before they
expire. If GitHub fails to create a new one, the current token is used until
its last minute. If the broker can't produce a token, the request is
rejected with 502: it never falls back to forwarding the caller's own
credentials. The response tells the caller GitHub's status code but nothing
GitHub said; the broker's log has the details.

Each decision is added to iron-proxy's audit log as annotations: `caller`,
`target`, `decision`, `owner` and `token_expires_at`. Tokens never appear in
the annotations or in the broker's logs.

## Security model

- **No credential in the sandbox.** Callers hold at most a placeholder, which
  is useless anywhere but through this proxy.
- **The App key stays out of the proxy.** The broker is a separate process,
  and should run as a separate user, so only it can read the key. If
  iron-proxy were compromised, the attacker could ask the broker for tokens
  within the configured grants, but couldn't take the key.
- **Policy lives in configuration.** The code has no built-in rules. Callers,
  their repositories and their permissions are in the configuration file,
  and the App's installations on GitHub set the outer limit.
- **Every token is limited.** Each grant lists its repositories and
  permissions explicitly. There is no "all repositories" option. The broker
  looks up the App's installation on each grant's owner and checks that it
  belongs to that owner, so a grant can't reach another account's
  repositories, even after a repository moves.
- **Removing a grant cuts it off at once; revoking its tokens is best
  effort.** Removing or changing a grant stops it from handing out tokens
  immediately, without waiting for anything in flight. The broker then
  revokes every token the grant created that may still be valid, retrying
  while it runs. A token can still stay valid until it expires, at most an
  hour after it was created:
  - if revoking it keeps failing;
  - if the broker stops before it succeeds, since it tries for only about
    10 seconds when stopping;
  - if the broker crashes, since pending revocations are kept only in memory.

What it doesn't do:

- It doesn't limit what a caller does with its own grants. A caller that is
  allowed `contents: write` on a repository can push to it through the proxy.
  Use branch rulesets on GitHub to protect important branches.
- Identifying callers by address assumes that callers can't use each other's
  addresses, and that they connect to iron-proxy directly, not through NAT or
  another proxy. On a Linux bridge, Incus's `security.ipv4_filtering` or an
  equivalent guarantees the first. Otherwise, give callers placeholder tokens.
- It handles `github.com`, `api.github.com` and `uploads.github.com`. Other
  GitHub hosts, such as `raw.githubusercontent.com` and `codeload.github.com`,
  are left alone. Only github.com is supported for now, not GitHub
  Enterprise Server.

## Setup

### 1. Create a GitHub App

On GitHub, go to *Settings → Developer settings → GitHub Apps → New GitHub
App*, or the same under an organization's settings.

- **Webhook:** turn it off (uncheck *Active*).
- **Repository permissions:** the most any caller may get. For coding agents,
  typically:
  - *Contents*, *Pull requests* and *Issues*: read and write
  - *Actions*, *Checks* and *Commit statuses*: read
  - Leave *Workflows* off, so callers can't change `.github/workflows`.
- **Where can this GitHub App be installed:** *Only on this account*, or *Any
  account* to install it on several of your organizations.

Then generate a private key, note the App's client ID, and install the App
on the repositories callers may use.

### 2. Configure the broker

```yaml
# /etc/github-app-broker/config.yaml
listen: /run/github-app-broker/broker.sock
socket_mode: "0660"              # the socket's group should be iron-proxy's

apps:
  agents:
    client_id: Iv23liXXXXXXXXXXXXXX
    private_key_file: /etc/github-app-broker/agents.pem   # mode 0400

callers:
  dev1:                          # a VM, recognized by its address
    sources: [10.20.30.11]
    grants:
      - app: agents
        owner: my-user
        repositories: [api, web]
        permissions:
          contents: write
          pull_requests: write
          issues: write
          actions: read
          checks: read
          statuses: read

  ci-runner:                     # a container, recognized by its placeholder
    token_file: /etc/github-app-broker/ci-runner.token
    default_owner: my-org        # for GraphQL, since it has two grants
    grants:
      - app: agents
        owner: my-user
        repositories: [api]
        permissions: {contents: read}
      - app: agents
        owner: my-org
        repositories: [deploy]
        permissions: {contents: read, pull_requests: write}
```

Reference:

| Key | Meaning |
|---|---|
| `listen` | Absolute path of the Unix socket iron-proxy connects to |
| `socket_mode` | The socket's mode, in octal. Default `0660` |
| `github.api_url` | GitHub's API. Default `https://api.github.com` |
| `apps.NAME.client_id` or `app_id` | The App. GitHub recommends the client ID |
| `apps.NAME.private_key_file` | The App's private key, PKCS #1 as GitHub generates it, or PKCS #8 |
| `callers.NAME.sources` | Addresses or CIDR ranges the caller connects from |
| `callers.NAME.token_file` | A file holding the caller's placeholder: at least 24 characters, random |
| `callers.NAME.default_owner` | The grant for requests that name no repository, when there are several |
| `callers.NAME.grants[].app` | The App installed on `owner` |
| `callers.NAME.grants[].owner` | The user or organization. One grant per owner |
| `callers.NAME.grants[].repositories` | Repository names, without the owner. The App's installation is looked up from the first one |
| `callers.NAME.grants[].permissions` | Permission names and `read`, `write` or `admin`. They can only narrow the App's own permissions |

A caller needs `sources`, `token_file`, or both. Relative file paths are
relative to the configuration file. The file must be a single YAML
document. Unknown keys are errors, and so are callers without tokens whose
sources overlap.

Check a configuration without starting the broker:

```sh
github-app-broker -check -config /etc/github-app-broker/config.yaml
```

### 3. Run the broker

```sh
go install github.com/ozen/github-app-broker/cmd/github-app-broker@latest
github-app-broker -config /etc/github-app-broker/config.yaml
```

The configuration path can also come from `GITHUB_APP_BROKER_CONFIG`.
`-log-level debug` logs each decision. Run the broker as its own user, with
iron-proxy's user in the socket's group. [`examples/`](examples/) has a
systemd unit.

- **SIGHUP** reloads the configuration. Grants that didn't change keep their
  tokens. Grants that changed or were removed stop getting tokens at once,
  and their tokens, including replaced ones that are still valid, are
  revoked in the background. An invalid new configuration is logged and
  ignored.
- **SIGTERM** stops the broker after requests in flight. It revokes all its
  tokens, including those a reload is still revoking, giving up after about
  10 seconds, and logs any it couldn't revoke; those expire within the hour.
  It does the same if the server fails.

While it runs, the broker holds a lock on `SOCKET.lock` next to the socket.
It replaces a socket left behind by one that crashed, but refuses to start
while another broker holds the lock or another process listens on the
socket.

### 4. Configure iron-proxy

Add the broker after the allowlist, for the GitHub hosts:

```yaml
transforms:
  - name: allowlist
    config:
      domains: [github.com, api.github.com, uploads.github.com]
  - name: grpc
    config:
      name: github-app-broker
      target: unix:///run/github-app-broker/broker.sock
      rules:
        - host: github.com
        - host: api.github.com
        - host: uploads.github.com
```

iron-proxy must run in its default `mitm` TLS mode, since the broker reads
and rewrites headers. iron-proxy always runs a plain-HTTP listener too; the
broker adds no token to requests that arrive on it, since iron-proxy would
forward them unencrypted. A Unix socket is required, not just recommended:
iron-proxy refuses TCP connections to loopback addresses by default, its
`grpc` calls included.

### 5. Configure the callers

Callers must trust iron-proxy's CA, and reach GitHub through iron-proxy,
either by DNS or `/etc/hosts` entries for the GitHub hosts, or as an HTTPS
proxy.

- **Recognized by address:** nothing else. `git` needs no credentials.
  `gh` refuses to run without a token, so set `GH_TOKEN` to any value. The
  broker replaces it.
- **Recognized by placeholder:** set `GH_TOKEN` to the placeholder. git
  sends credentials only after a 401, which a caller the broker can't
  recognize never gets, so send the placeholder with every request:

  ```sh
  git config --global http.https://github.com/.extraHeader "Authorization: Bearer $PLACEHOLDER"
  ```

To have commits authored by the App's bot, set git's identity to
`NAME[bot]` and `ID+NAME[bot]@users.noreply.github.com`, where `ID` comes
from `gh api /users/NAME%5Bbot%5D --jq .id`.

## Development

```sh
go test -race ./...
```

The end-to-end test runs the broker behind a real iron-proxy against the
real GitHub, with fake tokens, and checks how GitHub answers:

```sh
IRON_PROXY_BIN=/path/to/iron-proxy go test -tags e2e ./e2e
```

The live test uses a real App. It checks that a token reaches only its
grant's repository and permissions, and that GitHub refuses it after the
broker revokes it on a reload and on stop. It only reads. The App needs
Contents and Pull requests read access on the repository, which should be
private, since GitHub shows a public one to any token:

```sh
GAB_LIVE_CLIENT_ID=Iv23li... GAB_LIVE_KEY_FILE=/path/to/app.pem \
GAB_LIVE_OWNER=owner GAB_LIVE_REPO=repo go test -tags live ./e2e
```

## License

[Apache License 2.0](LICENSE)
