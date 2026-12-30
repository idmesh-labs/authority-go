# User-data plugin

An idmesh authority receives user attributes from its admin API and shares
them in three places: `/userinfo`, the admin users API, and extra claims of
signed access tokens. All three go through the same pluggable projection step,
so an operator can override, extend or remove user data without patching the
authority.

## Surfaces

| Surface | Applies to | Default fields |
| --- | --- | --- |
| `userinfo` | `GET /userinfo` | `sub`, `email`, `email_verified`, `avatar`, `additional` |
| `token` | extra claims in the signed access token | `sub`, `email`, `email_verified`, `preferred_username`, `avatar`, `additional` |
| `admin` | `GET/POST/PATCH /admin/v1/users` | `uid`, `fqid`, `username`, `email`, `status`, `mfa_enabled`, `additional` |

`additional` is a user-editable JSON object with predefined `name` and `avatar`
keys; `name` moved out of the old flat `display_name` field, and `avatar`
mirrors `additional.avatar`.

A plugin receives `UserDataContext`:

```json
{
  "surface": "userinfo",
  "user": { "id": "...", "fqid": "alice@idm:s1.corp", "username": "alice",
            "display_name": "Alice", "email": "alice@corp.local",
            "status": "active", "mfa_enabled": false, "created_at": 1766000000 },
  "base": { "sub": "alice@idm:s1.corp", "name": "Alice",
            "email": "alice@corp.local", "email_verified": true },
  "client_id": "shop",
  "node_id": "idm:s1.corp"
}
```

It returns a JSON object of claims. It may add, replace or delete any field.
Note that `user` contains the full stored record, including `password_hash` and
`totp_secret` for in-process plugins — never echo secrets into claims. Return
`null` (or an empty map) to keep the base claims; an empty object `{}` emits
no custom claims.

## Protocol invariants

The authority always enforces:

- Signed token fields `iss`, `sub`, `aud`, `exp`, `iat`, `jti`, `nonce`, `acr`,
  `amr` cannot be overridden by a plugin.
- `/userinfo` `sub` always comes from the verified access token.
- Admin `uid` and `fqid` always identify the stored user record.

If a plugin fails (non-2xx, invalid JSON, network error, or in-process error),
the authority logs the failure and falls back to the base claims. A plugin
outage never blocks login or administration.

## In-process hook (Go embedders)

Implement `UserDataPlugin` and assign it to `Service`:

```go
type CustomUserData struct{}

func (CustomUserData) Name() string { return "custom" }

func (CustomUserData) Project(ctx idmesh.UserDataContext) (map[string]any, error) {
    out := make(map[string]any, len(ctx.Base)+1)
    for k, v := range ctx.Base {
        out[k] = v
    }
    out["department"] = "sales"
    if ctx.Surface == idmesh.SurfaceAdmin {
        delete(out, "email") // hide email in admin listings
    }
    return out, nil
}

svc.UserDataPlugin = CustomUserData{}
```

`BaseUserInfoClaims`, `BaseTokenClaims` and `BaseAdminUserClaims` provide the
defaults if you want to rebuild claims from scratch.

## Out-of-process HTTP plugin (operators)

Set in `config.toml`:

```toml
user_data_plugin_url = "http://127.0.0.1:9100/project"
user_data_plugin_secret = "shared-secret"
```

or via `IDMESH_USER_DATA_PLUGIN_URL` and `IDMESH_USER_DATA_PLUGIN_SECRET`.

Contract: `POST <url>` with `Content-Type: application/json` and
`X-Plugin-Secret: <secret>`, body `UserDataContext` as above. Return `200 OK`
with a JSON object of claims. Non-2xx or a non-object body causes fallback to
default claims. The service can be written in any language, and is called for
each projection (at most once per `/userinfo`, token issuance, or admin user
response).

## Compatibility with the V authority

The V authority (`idmesh-labs/authority`) implements the same surfaces,
request body, response contract, config keys and environment variables, so a
single HTTP user-data plugin serves both implementations.
