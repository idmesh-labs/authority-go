# authority-go

The independent identity authority of idmesh, implemented in Go: a daemon
(`idmeshd`) and a control CLI (`idmeshctl`), backed by SQLite. Feature parity
with the V authority in [`idmesh-labs/authority`](https://github.com/idmesh-labs/authority).

## Status

v1 core implemented and tested:

- SQLite storage (WAL, parameterized queries) with a `Store` API
- Ed25519 node key, JWS (EdDSA) access tokens, JWKS
- Password login (Argon2id); second factors are auth-method plugins selected
  by config, with TOTP built in and an out-of-process HTTP plugin contract
- Magic-link login through a pluggable `Notifier` registry: console, SMTP,
  SMS gateway and an out-of-process webhook plugin, several active at once
- OAuth2 authorization code flow with mandatory PKCE (S256), refresh-token
  rotation with reuse detection, revocation, userinfo
- Consent page before a code is issued, bound to the browser session
- Browser sessions with `HttpOnly` cookies
- Layered rate limiting on login and magic-link endpoints
- Admin API: full CRUD for users, clients and peers; TOTP enrollment; password
  generation and one-time emailed reset links; peer tokens (client secret and
  generated passwords returned once)
- Federation: signed hash-chained event log, peer-token-authenticated pull,
  key publication, account links
- Outbound pull worker (`sync_interval_seconds`) with peer tokens sealed at
  rest under the node encryption key (X25519 + HKDF-SHA256 + AES-256-GCM)
- WebSocket push stream (`ws_listen`) on the same authority binary, with
  per-message peer-token auth, per-issuer hash-chain verification and ack replies
- Outbound WebSocket push dialer with per-peer push cursor and ack tracking
- HTTP event push (`POST /federation/v1/events`), peer-token authenticated,
  idempotent, sharing the same verification as the stream
- Direct HTTPS with `tls_cert`/`tls_key`, or TLS terminated at Caddy/Nginx
- Pluggable user-data projections: operators can override or extend user details
  in `/userinfo`, the admin users API and access-token JWT claims, either
  in-process (`UserDataPlugin`) or through an out-of-process HTTP plugin
  (`user_data_plugin_url`)

## Layout

```
idmesh/              the authority package (import github.com/idmesh-labs/authority-go/idmesh)
  config.go          TOML + env configuration
  models.go          domain models
  store.go           SQLite schema and user/client/session persistence
  store_oauth.go     authorization requests, codes, refresh tokens
  store_federation.go event log and peers
  store_magic.go     magic links
  keys.go            Ed25519 node key
  password.go        Argon2id
  totp.go            TOTP (RFC 6238)
  auth_jwt.go        signing and verifying access tokens
  service.go         authentication and OAuth service layer
  federation.go      event log signing, peer tokens, account links
  jwe.go             X25519 + HKDF + AES-256-GCM content encryption
  notifier.go        console, SMTP, SMS, webhook notifiers
  plugins.go         auth-method plugin host, TOTP + HTTP methods
  userdata.go        pluggable user-data projections (/userinfo, admin, token)
  sync.go            outbound pull/push and periodic worker
  ws.go              WebSocket push stream and envelope handling
  rate_limit.go      fixed-window limiter
  http.go            net/http routes (OAuth, userinfo, admin, federation)
cmd/idmeshd/         daemon
cmd/idmeshctl/       control CLI
config/example.toml
scripts/smoke.ps1
Dockerfile
```

## Build and run

Requires Go 1.26+ with CGO (for `mattn/go-sqlite3`) and a C compiler.

```sh
go build -o idmeshd ./cmd/idmeshd
go build -o idmeshctl ./cmd/idmeshctl

export IDMESH_ADMIN_TOKEN=change-me   # PowerShell: $env:IDMESH_ADMIN_TOKEN = 'change-me'
./idmeshd --config config/example.toml
```

Then:

```sh
curl http://127.0.0.1:8080/healthz
curl http://127.0.0.1:8080/.well-known/identity-node.json
curl http://127.0.0.1:8080/oauth/jwks.json
```

Create the first user and client:

```sh
curl -X POST -H "X-Admin-Token: change-me" -H "Content-Type: application/json" \
  -d '{"username":"alice","password":"secret12345","display_name":"Alice"}' \
  http://127.0.0.1:8080/admin/v1/users

curl -X POST -H "X-Admin-Token: change-me" -H "Content-Type: application/json" \
  -d '{"client_id":"shop","name":"Shop","redirect_uris":["http://shop.local/cb"]}' \
  http://127.0.0.1:8080/admin/v1/clients
```

The client secret is returned once. Then open `/oauth/authorize` with
`client_id`, `redirect_uri`, `state`, `code_challenge` (S256) and
`code_challenge_method=S256`, sign in, approve consent, and redeem the code at
`/oauth/token`.

## Tests

```sh
go test ./... -count=1
```

The HTTP layer is additionally covered by `scripts/smoke.ps1` on Windows.

## Docker

```sh
docker build -t idmesh/authority-go .
docker run -p 8080:8080 -v idmesh-data:/data \
  -e IDMESH_ADMIN_TOKEN=change-me idmesh/authority-go
```

## Data and keys

- SQLite database: `data/idmesh.db` (WAL).
- Node signing key: `data/node.key` (0600 on Unix).
- Node encryption key: `data/node.enc.key` (0600 on Unix).
- Back up all three, with separate custody for the keys.
- FQIDs are `username@<node_id>` in v1, e.g. `alice@idm:s1.corp`.

## User-data plugin

See [docs/user-data-plugin.md](docs/user-data-plugin.md) for the override
contract: in-process `UserDataPlugin` hooks and the out-of-process HTTP plugin
configured with `user_data_plugin_url` / `IDMESH_USER_DATA_PLUGIN_URL`.

## Compatibility

The HTTP and WebSocket APIs match the V authority; see the shared protocol
contract in [idmesh-labs/spec](https://github.com/idmesh-labs/spec) and the
family docs in [idmesh-labs/idmesh](https://github.com/idmesh-labs/idmesh).
Clients of the V authority (console, SDKs) can talk to this daemon unchanged.

## License

MIT.
