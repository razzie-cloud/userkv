# UserKV

Private HTTP API for small, durable JSON preferences. Every key belongs to a
user UUID and a writing app origin. Only the writer can update or delete it.
Use the private service address `http://userkv:8080` from trusted backends.

## Calling the API

First verify the Access Gateway assertion on the original app request,
including its audience, method, URI and forwarded identity. Forward only
the unchanged `X-Auth-Request-Token` assertion to UserKV. Use a short deadline,
disable redirects and never log, persist or return the assertion. UserKV checks
the Gateway signature, issuer, UUID, app origin and lifetime. It trusts the app
to verify the original request binding. A holder can act as the signed app for
this user until expiry (up to one minute), including after logout.

For example, Home creates a value for the current user.

```http
PUT /v1/kv/global.theme HTTP/1.1
Host: userkv:8080
X-Auth-Request-Token: <Home assertion>
Content-Type: application/json
If-None-Match: *
UserKV-Readers: https://notes.example.org, https://files.example.org

"dark"
```

Notes reads with its own assertion for the same user.

```http
GET /v1/kv/global.theme?writer=https%3A%2F%2Fhome.example.org HTTP/1.1
Host: userkv:8080
X-Auth-Request-Token: <Notes assertion>
```

- Omit `writer` for your own keys. Only GET accepts it. Match origins exactly,
  including ports. Keys match `[a-z][a-z0-9._-]{0,127}`.
- GET returns 200 with the original bytes and a quoted ETag. Default only on
  404. Treat 403 as denied and discard cached copies. Recheck shared reads.
- Create returns 201. Replace with PUT or reset with DELETE using `If-Match`
  and the current quoted ETag. Both return 204. Every PUT returns a fresh
  ETag. Refetch on 412 or uncertain write outcomes before retrying.
- Set `UserKV-Readers` to `self`, `*` (including future apps) or an exact
  comma-separated list up to 8 KiB. Omit for private creation or to retain
  current scope. To change only scope, PUT the same value with a new scope.
- JSON null is a value. Limits are 64 KiB per value, 256 keys and 1 MiB per
  user across apps. Quota conflicts return 409. Errors use a JSON `error` code.
  On 401 check assertion validity. On 503 preserve existing settings.

## Operations

Set `ACCESS_GATEWAY_URL` to the trusted discovery origin and configure
`POSTGRES_URI` (optional `POSTGRES_PASSWORD_FILE`) or `POSTGRES_URI_FROM`
with `BROKER_TOKEN_FILE` and optional `BROKER_CA_FILE`. Direct configuration
wins. Use a dedicated UTF-8 PostgreSQL database. The broker grant is
`postgres/userkv`. Defaults are `SERVICE_PORT=8080` and `LOG_LEVEL=INFO`.
Run `go run ./cmd/userkv` or build the Dockerfile. Startup applies locked
Goose migrations and fetches Gateway keys. Private GET/HEAD probes are
`/healthz` and `/readyz`. Readiness requires fresh database checks and usable
discovery keys. All replicas share PostgreSQL.

Back up the entire database with pg_dump and verify pg_restore into an empty
database. Preserve writer and reader origins across restores. Changing an
origin changes app identity. Account disabling retains preferences. Do not
store secrets, authoritative access decisions or application records here.

## Checks

Use a disposable loopback PostgreSQL database in `TEST_DATABASE_URL` for
persistence and concurrency tests. Tests apply migrations and insert fixtures.

```sh
go build ./...
go vet ./...
go test ./...
go test -race ./...
docker build -t userkv:test .
```
