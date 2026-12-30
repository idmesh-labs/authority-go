# API reference

See the [shared authority API](https://idmesh-labs.github.io/authority/api.html)
for the full HTTP contract. The Go authority implements the same endpoints as
the V authority, including:

- `GET/POST /admin/v1/users`, `GET/PATCH/DELETE /admin/v1/users/{uid}`
- `POST /admin/v1/users/{uid}/password` (`generate`, `reset_link`, or explicit `password`)
- `GET/POST /oauth/password-reset` (one-time user password reset form)
- `GET/POST /admin/v1/clients`, `GET/PATCH/DELETE /admin/v1/clients/{client_id}`
- `GET/POST /admin/v1/peers`, `GET/PATCH/DELETE /admin/v1/peers/{node_id}`
- `POST /admin/v1/peers/{node_id}/token`, `POST /admin/v1/peers/{node_id}/outbound-token`
- `POST /admin/v1/users/{uid}/mfa`, `POST /admin/v1/users/{uid}/mfa/verify`
- All OAuth2, discovery, userinfo, federation and WebSocket endpoints

Users carry an `additional` JSON object with predefined `name` and `avatar`
keys, editable via admin create/patch and visible in `/userinfo`, JWT claims
and admin responses. `name` replaced the old top-level `display_name`.

Read the [user-data plugin guide](user-data-plugin.md) to override the user
details returned by `/userinfo`, admin user responses and access-token claims.
