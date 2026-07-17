# Findings

Six auth vulnerabilities, each implemented in `vulnerable/server` and fixed in
`hardened/server`. The two servers are the same service; the diff between their
`token.go` / `webhook.go` files is the fix. Every issue is reproducible with the
`exploits/` suite (`make exploit-vulnerable` vs `make exploit-secure`) and, for
the token-shape issues, with `tokenlint`.

A recurring theme maps to the OWASP Top 10 **A01: Broken Access Control** and
**A07: Identification & Authentication Failures**: a LiveKit access token is a
bearer credential whose *grants* are the authorization decision. Getting the
grants wrong — or letting the client choose them — is the whole attack surface.

> **LiveKit nuance used throughout:** in a video grant, if the publish/subscribe
> permissions (`canPublish`, `canSubscribe`, `canPublishData`) are left **unset**,
> LiveKit grants them **all** by default. "Unset" is not "denied." The hardened
> server sets them explicitly.

---

## V1 — API secret exposed / client-side token minting

**Severity:** Critical
**Where:** `vulnerable/server/main.go:52` (`handleConfig`, secret returned at line 56)
**LiveKit surface:** the API secret that signs every access token

**What's wrong:** `GET /config` returns `apiSecret` to the browser so the client
can "mint its own tokens." The signing secret is the root of trust for the entire
project — anyone who can sign tokens can grant themselves any permission in any
room.

**Exploit:** `GET /config`, read `apiSecret`, then mint an admin token for any
room entirely offline — no further server interaction. See `exploits` V1, which
forges a `roomAdmin` token from the leaked secret.

**Fix:** the secret lives only in the server's environment and never appears in a
response. The frontend receives a *finished* token from an authenticated
endpoint; there is no `/config` endpoint (`hardened/server/main.go:48`).

**Detect in review:** grep for the secret env var (`LIVEKIT_API_SECRET`,
`apiSecret`) anywhere in a response body, template, or client bundle. Any path
from the secret to the wire is the bug.

---

## V2 — Unauthenticated, attacker-controlled token endpoint

**Severity:** Critical
**Where:** `vulnerable/server/token.go:31` (identity) and `:34` (room), both from the request body
**LiveKit surface:** video grant — `roomJoin`, participant identity (`sub`)

**What's wrong:** `POST /token` accepts `{room, identity}` from the request body
with no authentication and returns a token for exactly those values. Identity and
room are authorization inputs; taking them from the caller lets anyone be anyone,
anywhere.

**Exploit:** `POST /token {"room":"victim-room","identity":"mallory"}` with no
credentials returns a valid join token for `victim-room` as `mallory`. See
`exploits` V2.

**Fix:** the endpoint requires a session (a demo bearer token; see
`hardened/server/session.go:25`). Identity and room are derived from the
authenticated principal (`hardened/server/token.go:19`), never from the body —
a malicious body is ignored.

**Detect in review:** any token endpoint that reads `identity`/`room` from the
request and passes them into the grant without an auth check between.

---

## V3 — Over-broad grants (roomAdmin + wildcard publish)

**Severity:** High
**Where:** `vulnerable/server/token.go:35` (`RoomAdmin`) and `:36` (`CanPublish`)
**LiveKit surface:** video grant — `roomAdmin`, `canPublish`, `canPublishSources`

**What's wrong:** every issued token sets `roomAdmin: true` and a wildcard
`canPublish` with no `canPublishSources`. Any participant can moderate and kick
others, and can publish camera and screen share, not just a microphone.

**Exploit:** join as an ordinary user and inspect the token (`tokenlint`) — it
carries `roomAdmin` and unrestricted publish. See `exploits` V3.

**Fix:** role-scoped least-privilege grants (`hardened/server/token.go:52`,
`grantForRole`). A **listener** gets `canSubscribe: true`, `canPublish: false`,
`canPublishData: false`. A **caller** gets `canPublish: true` restricted to
`canPublishSources: ["microphone"]`. No `roomAdmin`.

```
- RoomAdmin: true, CanPublish: true                       // vulnerable
+ // listener: CanSubscribe: true, CanPublish: false
+ // caller:   CanPublish: true, CanPublishSources: ["microphone"]
```

**Detect in review:** `roomAdmin: true` on a participant token; `canPublish`
without a matching `canPublishSources`. `tokenlint` flags both (`ROOM_ADMIN`,
`WILDCARD_PUBLISH`), and flags unset publish perms as `IMPLICIT_PUBLISH`.

---

## V4 — Missing / excessive token expiry

**Severity:** Medium
**Where:** `vulnerable/server/token.go:42` (`SetValidFor(30 * 24 * time.Hour)`)
**LiveKit surface:** token `exp`

**What's wrong:** tokens are valid for 30 days. `exp` gates the initial
connection, so a leaked token is a near-permanent room key. (A token with no
`exp` at all — see the `no-expiry` fixture — never expires.)

**Exploit:** obtain any token and observe its lifetime (`tokenlint` reports
`ttl`). A token captured once works for a month. See `exploits` V4.

**Fix:** short TTL — `SetValidFor(15 * time.Minute)`
(`hardened/server/token.go:28`). LiveKit auto-refreshes tokens for connected
clients, so a short TTL does not disrupt live sessions; it only shortens the
window a *leaked* token is useful.

**Revocation nuance:** on **LiveKit Cloud**, removing a participant or changing
permissions sets a server-side cutoff keyed on `nbf`, rejecting older tokens.
**Self-hosted** livekit-server has no such revocation — a short TTL is the only
control. This project runs self-hosted, so it relies on TTL.

**Detect in review:** `SetValidFor` with a multi-hour/day duration, or a token
path that never sets one. `tokenlint` flags `NO_EXPIRY` and `LONG_EXPIRY`
(default max 1h).

---

## V5 — Unverified webhook receiver

**Severity:** High
**Where:** `vulnerable/server/webhook.go:33` (parses body) → `:39` (acts on it), no signature check
**LiveKit surface:** webhook signature (`Authorization` header, verified against the API secret)

**What's wrong:** the webhook endpoint parses and acts on events
(`room_started`, `participant_joined`, …) without verifying LiveKit's signature.
Anyone who can reach the endpoint can forge events and trigger whatever the
handler does (provisioning, recording, notifications, billing). This is OWASP
**A08: Software & Data Integrity Failures**.

**Exploit:** `POST /webhook` a forged `room_started` event with no signature; the
server accepts it (HTTP 200) and acts. See `exploits` V5.

**Fix:** verify before trusting — `webhook.ReceiveWebhookEvent(r, provider)` with
`auth.NewSimpleKeyProvider(apiKey, apiSecret)` (`hardened/server/webhook.go:17`).
An unsigned or forged request is rejected with 401.

**Detect in review:** a webhook handler that calls `json.Unmarshal` on the body
without a `ReceiveWebhookEvent` / signature-verification step first.

---

## V6 — SIP grant handed to normal users

**Severity:** High
**Where:** `vulnerable/server/token.go:38` (`SetSIPGrant{Admin: true, Call: true}`)
**LiveKit surface:** SIP grant — `admin`, `call`

**What's wrong:** every token includes a full SIP grant, letting any participant
place outbound SIP calls — a toll-fraud and abuse vector unrelated to joining a
voice room.

**Exploit:** inspect any issued token (`tokenlint`) — it carries
`sip: {admin, call}`. See `exploits` V6.

**Fix:** ordinary participants get no SIP grant at all (the hardened
`grantForRole` never sets one). If telephony is genuinely needed, it belongs on a
separate, narrowly-scoped path for that specific integration.

**Detect in review:** any `SetSIPGrant` / `sip` claim on a general participant
token. `tokenlint` flags `SIP_GRANT` on any token carrying one.

---

## How each is caught

| ID | Exploit proof | tokenlint | CI gate |
|----|---------------|-----------|---------|
| V1 | forges admin token from leaked secret | — | `gitleaks` (secret in a response is a code smell reviewers catch) |
| V2 | joins victim-room as mallory, no auth | — | — |
| V3 | reads roomAdmin/wildcard from a user token | `ROOM_ADMIN`, `WILDCARD_PUBLISH` | fixtures |
| V4 | 30-day lifetime on a user token | `NO_EXPIRY`, `LONG_EXPIRY` | fixtures |
| V5 | forged unsigned webhook accepted | — | — |
| V6 | SIP grant on a user token | `SIP_GRANT` | fixtures |
