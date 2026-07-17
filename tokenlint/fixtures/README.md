# fixtures

Sample LiveKit tokens for the linter's tests and CI.

> **These tokens are signed with a FAKE, throwaway secret** (`fixture-secret-not-real-do-not-use`,
> see [`../gen/main.go`](../gen/main.go)). They are not real credentials and grant
> access to nothing. Regenerate with `make fixtures`.

| File | Expected finding(s) | Exit |
|------|---------------------|------|
| `clean.jwt` | none (least-privilege caller) | 0 |
| `over-broad.jwt` | `ROOM_ADMIN`, `ROOM_CREATE`, `INGRESS_ADMIN`, `WILDCARD_PUBLISH` | 1 |
| `wildcard-publish.jwt` | `WILDCARD_PUBLISH` | 1 |
| `sip.jwt` | `SIP_GRANT` | 1 |
| `long-expiry.jwt` | `LONG_EXPIRY` | 1 |
| `no-expiry.jwt` | `NO_EXPIRY` | 1 |
| `missing-room.jwt` | `MISSING_ROOM` | 1 |
