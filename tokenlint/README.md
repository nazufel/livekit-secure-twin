# tokenlint

A single-file Go CLI that decodes a LiveKit access token and flags dangerous
grants. It parses the JWT **without verifying the signature** — it inspects
claims, it does not authenticate.

## Usage

```bash
go build -o bin/tokenlint ./tokenlint     # or: make tokenlint

./bin/tokenlint <jwt>
./bin/tokenlint --file token.txt
./bin/tokenlint --json <jwt>              # machine-readable
./bin/tokenlint --max-ttl 30m <jwt>       # override the max lifetime (default 1h)
./bin/tokenlint --admin <jwt>             # suppress admin-grant findings for an intended admin token
```

**Exit codes:** `0` clean · `1` findings present · `2` malformed token.

## Checks

| Code | Meaning |
|------|---------|
| `ROOM_ADMIN` / `ROOM_CREATE` / `INGRESS_ADMIN` / `ROOM_RECORD` | privileged grant on a non-admin token |
| `WILDCARD_PUBLISH` | `canPublish: true` with no `canPublishSources` |
| `IMPLICIT_PUBLISH` | publish perms unset — LiveKit grants all by default |
| `SIP_GRANT` | a SIP grant is present |
| `NO_EXPIRY` / `LONG_EXPIRY` | no `exp`, or lifetime beyond the max TTL |
| `MISSING_ROOM` | `roomJoin`/`roomAdmin` set but `room` empty |

A token is treated as an intended admin (suppressing the admin-grant findings) if
its identity or metadata mentions "admin", or with `--admin`.

## Fixtures

[`fixtures/`](fixtures/) holds one clean token and one per finding class,
regenerated with `make fixtures` (see [`gen/`](gen/)). `go test ./tokenlint/...`
asserts each fixture produces the expected findings; CI also asserts exit codes.
