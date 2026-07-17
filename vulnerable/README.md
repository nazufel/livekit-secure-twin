# vulnerable/server

> ⚠️ **Intentionally insecure. Do not deploy.** Every handler here demonstrates a
> real LiveKit auth mistake. It exists only so the hardened variant has something
> to fix.

A single HTTP token service that reproduces six common mistakes (V1–V6, see
[`../FINDINGS.md`](../FINDINGS.md)):

| | Vulnerability | Where |
|---|---|---|
| V1 | `GET /config` leaks the API secret to the browser | `main.go` |
| V2 | `POST /token` trusts `room`/`identity` from the body, no auth | `token.go` |
| V3 | every token gets `roomAdmin` + wildcard publish | `token.go` |
| V4 | 30-day token TTL | `token.go` |
| V5 | `POST /webhook` acts on events without verifying the signature | `webhook.go` |
| V6 | every token carries a full SIP grant | `token.go` |

## Run

```bash
make up          # local livekit-server
make vulnerable  # this server, on :8080
make exploit-vulnerable   # prove every exploit works (all SUCCEEDED)
```

Endpoints: `POST /token`, `POST /webhook`, `GET /config`.
