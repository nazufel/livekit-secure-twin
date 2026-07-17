# hardened/server

The same token service as [`../vulnerable/server`](../vulnerable/server), with
every mistake fixed. Compare the two `token.go` / `webhook.go` files — the diff is
the lesson. Fixes are documented in [`../FINDINGS.md`](../FINDINGS.md).

What changes:

- **V1** — no endpoint returns the secret; it never leaves the process.
- **V2** — `POST /token` requires a session (bearer). Identity and room come from
  the authenticated principal, never the request body.
- **V3** — role-scoped least-privilege grants (listener vs caller).
- **V4** — 15-minute token TTL; LiveKit auto-refreshes live clients.
- **V5** — `POST /webhook` verifies the LiveKit signature before acting.
- **V6** — no SIP grant on participant tokens.

## Demo sessions

Authentication is a static map of demo bearer tokens (`session.go`) standing in
for a real IdP. Present one as `Authorization: Bearer <token>`:

| Bearer | Identity | Role | Grant |
|--------|----------|------|-------|
| `demo-alice-caller` | alice | caller | subscribe + publish microphone |
| `demo-bob-listener` | bob | listener | subscribe only |

## Run

```bash
make up        # local livekit-server
make secure    # this server, on :8080
make exploit-secure    # confirm every exploit is BLOCKED

# example: mint a caller token
curl -s -X POST http://localhost:8080/token \
  -H 'Authorization: Bearer demo-alice-caller' | jq
```
