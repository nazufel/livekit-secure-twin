# Plan: livekit-secure-twin

## Context

This repo currently contains only `spec.md`. The goal is to build the project it
describes: a small LiveKit voice-agent app built **twice** — a `vulnerable/`
variant and a `hardened/` variant that share the same agent and frontend and
differ only in the token/auth layer — plus a standalone `tokenlint` CLI and a
`FINDINGS.md` that maps each vulnerability to its fix.

The deliverable's value is the **security narrative**, not the app: it
demonstrates deep understanding of LiveKit's JWT access-token and grant model by
shipping realistic mistakes and their least-privilege fixes side by side. All
code will be open source under MIT, with no warranty. Success = a security
engineer clones, reads `FINDINGS.md`, runs `tokenlint` over the fixtures, and
understands every issue in under 15 minutes; both variants actually run against
a local LiveKit server.

## Verified API ground truth (current, as of research)

- Server SDK module: `github.com/livekit/server-sdk-go/v2` (Go 1.18+).
- Token minting (`github.com/livekit/protocol/auth`):
  ```go
  at := auth.NewAccessToken(apiKey, apiSecret)
  at.SetVideoGrant(&auth.VideoGrant{RoomJoin: true, Room: room}).
     SetIdentity(identity).
     SetValidFor(time.Hour)
  jwt, err := at.ToJWT()
  ```
- `VideoGrant.CanPublish / CanSubscribe / CanPublishData` are `*bool` — **nil
  means "unset"**, which the linter must treat distinctly from `false`.
  `CanPublishSources []string` restricts to `microphone`, `camera`,
  `screen_share`, `screen_share_audio`.
- SIP grant: `at.SetSIPGrant(&auth.SIPGrant{Admin: bool, Call: bool})`.
- Webhook verification:
  ```go
  event, err := webhook.ReceiveWebhookEvent(r, auth.NewSimpleKeyProvider(apiKey, apiSecret))
  ```
- `exp` gates only the initial connection; LiveKit auto-refreshes connected
  clients. Revocation via `nbf` is a Cloud feature; self-hosted relies on short
  TTL. (Documented in findings, not built around.)

## Decisions (confirmed with user)

- **Environment: local `livekit-server` via Docker only.** All run/verification
  docs target a self-hosted `livekit-server` in dev mode (ships with the
  well-known dev credentials `devkey` / `secret` — a documented public dev
  pair, *not* a real secret). No LiveKit Cloud account needed; anyone who clones
  can reproduce everything. A `docker-compose.yml` (or documented `docker run`)
  at repo root brings up the server. Cloud-only `nbf` revocation is described in
  FINDINGS.md but not required to run.
- **Exploits are runnable, not just documented.** Ship an `exploits/` directory
  with a small runnable proof per vulnerability that concretely demonstrates the
  attack against the running vulnerable server. This is the strongest portfolio
  signal.
- **V7 skipped.** Main branch stays clean; FINDINGS notes gitleaks catches the
  committed-secret class without staging a real leak.

## Repo layout (from spec §4)

```
livekit-secure-twin/
  README.md            FINDINGS.md            LICENSE (MIT)
  Makefile             # canonical command interface (make vulnerable/secure/audit)
  .gitignore           .env.example           .gitleaks.toml
  docker-compose.yml   livekit.yaml           # local livekit-server (dev creds)
  .github/workflows/ci.yml
  vulnerable/server/   + README ("do not deploy" banner)
  hardened/server/     + README
  agent/               shared Python livekit-agents echo agent
  frontend/            LiveKit React starter, points at TOKEN_SERVER_URL
  tokenlint/main.go    tokenlint/fixtures/   tokenlint/gen/ (fixture generator)  + README
  exploits/            runnable proof-of-exploit per vulnerability  + README
```

`agent/` and `frontend/` stay shared and variant-agnostic — only the token
server URL they call changes, via env var. The entire vulnerable↔hardened diff
lands in the token layer, which is the story.

## Build order

1. **Scaffold**: repo files, `.gitignore` (env/secrets/build artifacts),
   `.env.example` (`LIVEKIT_URL`, `LIVEKIT_API_KEY`, `LIVEKIT_API_SECRET`
   placeholders), MIT `LICENSE`, README skeleton, `.gitleaks.toml`, and
   `docker-compose.yml` + `livekit.yaml` running `livekit-server` in dev mode
   with the public `devkey`/`secret` dev pair (documented as a non-secret).

2. **Shared `agent/`** (Python `livekit-agents`, trivial echo/assistant) and
   **`frontend/`** (stock LiveKit React starter) wired to `TOKEN_SERVER_URL`.
   Do not build a custom UI; change only where the token comes from.

3. **`vulnerable/server/`** (Go) — one HTTP token endpoint implementing V1–V6 as
   real, runnable code (not comments):
   - **V1** Secret exposed / client-side minting — server hands the API secret
     to the frontend (or an endpoint returns it), so anyone can forge tokens.
   - **V2** Unauthenticated endpoint — `POST /token` trusts `{room, identity}`
     from the body with no session; attacker joins any room as anyone.
   - **V3** Over-broad grants — every token sets `RoomAdmin: true` and wildcard
     `CanPublish` with no `CanPublishSources`.
   - **V4** Missing/excessive expiry — no `exp` or multi-day TTL.
   - **V5** Unverified webhook receiver — consumes `room_started` /
     `participant_joined` without verifying the signature.
   - **V6** SIP grant to normal users — `SIPGrant{Admin: true, Call: true}`.
   - Confirm the app connects and runs against this server.

4. **`hardened/server/`** — copy the vulnerable server, then fix each finding,
   keeping the diff minimal and legible (no abstractions that hide the
   difference):
   - Secret only in backend env; frontend gets a finished token from an
     authenticated endpoint.
   - Session-gated endpoint (hardcoded demo session — single signed cookie or a
     static bearer the README explains; no DB/auth provider). `room` derived
     from authorized context, `identity` from the authenticated principal —
     never from the body.
   - Role-scoped least-privilege grants:
     - Listener: `RoomJoin, CanSubscribe: true, CanPublish/CanPublishData: false`.
     - Caller: `RoomJoin, CanPublish: true, CanPublishSources: ["microphone"],
       CanSubscribe: true`.
     - No `RoomAdmin`, no SIP.
   - Short TTL (`SetValidFor(time.Hour)` or less); document Cloud vs self-hosted
     revocation nuance.
   - Webhook receiver verifies signature via `webhook.ReceiveWebhookEvent` +
     `auth.NewSimpleKeyProvider`; reject on mismatch.

5. **`tokenlint/`** — single-file Go CLI. `tokenlint <jwt>` / `--file token.txt`
   decodes without verifying the signature and prints grants human-readably.
   Flags dangerous patterns and sets exit codes:
   - `RoomAdmin: true` on a non-admin token.
   - No `exp`, or `exp` more than a configurable max TTL (default 1h) past
     `nbf`/`iat`.
   - `CanPublish: true` with no `CanPublishSources` (wildcard publish). (Uses the
     `*bool` nil/false/true distinction.)
   - Any SIP grant present.
   - `RoomCreate` / `IngressAdmin` / `RoomRecord` on a non-admin token.
   - `room` empty while `roomJoin`/`roomAdmin` set.
   - `--json` for machine-readable output. Exit: `0` clean, `1` findings, `2`
     malformed.
   - `tokenlint/gen/` helper (checked in) mints fixtures via the server SDK with
     a **throwaway secret documented as fake**. `fixtures/`: one clean
     least-privilege token + one per vulnerability class (over-broad,
     no-expiry, sip-enabled, wildcard-publish). Verify it flags each bad token
     and passes the clean one.

6. **`exploits/`** — one small runnable proof per vulnerability, each pointed at
   the running vulnerable server (`TOKEN_SERVER_URL`), with a README index. Keep
   each self-contained and short:
   - **V1** — load the secret the vulnerable server leaks, then mint a forged
     admin token for an arbitrary room entirely client-side.
   - **V2** — `POST /token {room, identity}` for a room/identity the caller was
     never authorized for; show the endpoint hands back a valid join token.
   - **V3** — decode an issued token (pipe through `tokenlint`) to show
     `roomAdmin` + wildcard publish on an ordinary participant.
   - **V4** — show the issued token has no/oversized `exp` (via `tokenlint`),
     i.e. a leaked token never expires.
   - **V5** — `POST` a forged `room_started`/`participant_joined` webhook with no
     valid signature and show the vulnerable receiver acts on it; the hardened
     receiver rejects it.
   - **V6** — show the issued token carries `sip.call`, the toll-fraud vector.
   - Written in Go (curl-style HTTP for endpoint/webhook cases; SDK for the
     forge case) so it stays in-stack and CI-buildable. Each script prints a
     clear "EXPLOIT SUCCEEDED against vulnerable / BLOCKED against hardened"
     line so the contrast is legible. Point the same scripts at the hardened
     server to show them failing.

7. **`FINDINGS.md`** — one section per V1–V6 using the spec §7 template
   (Severity / Where `file:line` / LiveKit surface / What's wrong / Exploit /
   Fix with grant diff / Detect in review). Fill `Where` from the real line
   numbers in the two servers after they're written.

8. **CI** (`.github/workflows/ci.yml`), fast and green on main:
   - `secret-scan`: `gitleaks detect` with `.gitleaks.toml` (main stays clean;
     `devkey`/`secret` and fixture throwaway secrets allowlisted so they don't
     trip the gate).
   - `deps`: `govulncheck ./...` for Go modules; `pip-audit` for the agent.
   - `tokenlint`: build the linter, run over every `fixtures/` file, assert exit
     codes and (with `--json`) that each expected finding is present. This proves
     the tooling works.
   - `build`: compile Go servers + linter + `exploits/`; `pip install` the agent
     to catch import breakage.

9. **`Makefile` + README final pass.** The `Makefile` is the canonical command
   interface (self-documenting `make help`): `make up/down`, `make vulnerable`,
   `make secure`, `make agent`, `make frontend`, `make build`, `make tokenlint`,
   `make fixtures`, `make exploit-vulnerable`/`exploit-secure`, `make audit`
   (linter over fixtures + govulncheck + pip-audit + gitleaks, mirrors CI), `make
   test`. Defaults target the local dev creds so `make vulnerable` works out of
   the box. README carries: one-paragraph pitch, findings table, a prominent
   "vulnerable/ is intentionally insecure — do not deploy" banner, **numbered
   1-2-3-4 build/run/test steps** driven by the make targets, a make-target
   reference, repo layout, and links to `FINDINGS.md` and `tokenlint/`. Keep the
   Makefile and the README's numbered steps in lockstep. (Both scaffolded early —
   Makefile and README already exist in the repo — and finalized here once all
   paths are real.)

## Guardrails (from spec §10)

- Never commit real secrets. `.env` git-ignored; only `.env.example` tracked.
  Fixtures signed with a fake, documented throwaway secret.
- Use current SDK signatures (above); if an API differs, prefer the SDK's actual
  signature and note the deviation in the commit message.
- Keep the vulnerable↔hardened diff minimal — the git diff is the teaching
  artifact. Commit in logical steps (scaffold → vulnerable → hardened → linter →
  findings → CI) so history tells the story.
- Don't gold-plate the app/agent; effort goes into the token layer, linter, and
  FINDINGS.md.

## Verification

- `tokenlint`: `go test ./tokenlint/...` (if tests added) + run the linter over
  every fixture and assert the documented exit codes locally, mirroring CI.
- Both servers compile (`go build ./...`) and `govulncheck ./...` is clean.
- Agent imports cleanly (`pip install` in a venv).
- End-to-end (no cloud creds needed): `docker compose up` the local
  `livekit-server` (dev `devkey`/`secret`), start a token server, run the agent,
  open the frontend, and confirm a participant connects and audio flows.
- Exploit proof: run each `exploits/` script against the **vulnerable** server
  and confirm "EXPLOIT SUCCEEDED"; run the same scripts against the **hardened**
  server and confirm "BLOCKED". This is the core demonstration.
- CI green on main.
