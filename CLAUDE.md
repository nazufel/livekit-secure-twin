# CLAUDE.md

Guidance for agents working in this repo. Read `spec.md` and `PLAN.md` first —
they are the source of truth for *what* to build. This file is *how* to build it.

## What this project is

`livekit-secure-twin` is a security teaching artifact: one small LiveKit
voice-agent app built twice — a `vulnerable/` variant and a `hardened/` variant
that differ **only** in the token/auth layer — plus a `tokenlint` CLI, runnable
`exploits/`, and a `FINDINGS.md` mapping each vulnerability to its fix. The
audience is a human security interviewer reading the code and the git history.
Optimize for *legibility to that reader*, not for feature count.

## The one rule that overrides everything

**`vulnerable/` is intentionally insecure. Do not "fix" it.** Its flaws (V1–V6
in `spec.md` §5) are the teaching content. When you touch `vulnerable/`, your job
is to make the mistake realistic and clearly the kind a real developer makes —
not to secure it. Every security best practice below applies to `hardened/`,
`tokenlint/`, `agent/`, `exploits/`, CI, and shared code — **never** to
`vulnerable/`, with the sole exceptions that always hold: **no real secrets, ever**,
and the "do not deploy" banner stays prominent.

Keep the `vulnerable/` ↔ `hardened/` diff **minimal and legible**. The git diff
is the lesson. Do not refactor the two into shared abstractions that hide the
difference. Duplication between the two variants is correct here.

## Repo layout

```
vulnerable/server/   insecure Go token endpoint (intentional V1–V6)
hardened/server/     secure Go token service (the fixes)
agent/               shared Python livekit-agents echo agent
frontend/            stock LiveKit React starter, env-pointed at a token server
tokenlint/           single-file Go JWT-grant linter + fixtures + generator
exploits/            runnable proof-of-exploit per vulnerability (Go)
docker-compose.yml   local livekit-server (dev creds) — the only runtime env
FINDINGS.md          per-vulnerability writeup
```

## Common commands

The `Makefile` is the canonical command interface — keep it working and keep new
commands wired through it (a human runs `make` to see everything). The key
targets: `make up`/`down` (local livekit-server), `make vulnerable`, `make
secure`, `make agent`, `make frontend`, `make build`, `make tokenlint`, `make
fixtures`, `make exploit-vulnerable`/`exploit-secure`, `make audit`, `make
test`. Underlying commands they wrap:

```bash
docker compose up -d            # local livekit-server (dev key: devkey / secret)
go build ./...                  # compile servers, tokenlint, exploits
go vet ./... && govulncheck ./...
go test ./...
go run ./tokenlint --file token.txt         # or: go run ./tokenlint <jwt>
go run ./tokenlint --json <jwt>             # machine-readable, for CI asserts
python -m venv .venv && . .venv/bin/activate && pip install -r agent/requirements.txt
```

Exit codes for `tokenlint`: `0` clean, `1` findings present, `2` malformed token.

`README.md` carries the human-facing docs: the findings table, numbered
build/run/test steps, and the make-target reference. When you add or rename a
command, update both the `Makefile` and the README's numbered steps so they stay
in lockstep.

## LiveKit — follow the docs, don't guess

When unsure about a grant name, field, or API, check the docs rather than
inventing: <https://docs.livekit.io/frontends/reference/tokens-grants/> and the
server SDK on pkg.go.dev. If the real SDK signature differs from `spec.md` or
`PLAN.md`, **prefer the SDK's actual signature** and note the deviation in the
commit message.

Verified current APIs (as of the plan's research — re-check if the build breaks):

- Server SDK module: `github.com/livekit/server-sdk-go/v2` (note the `/v2`).
- Mint tokens with `github.com/livekit/protocol/auth`:
  ```go
  at := auth.NewAccessToken(apiKey, apiSecret)
  at.SetVideoGrant(&auth.VideoGrant{RoomJoin: true, Room: room}).
      SetIdentity(identity).
      SetValidFor(time.Hour)
  jwt, err := at.ToJWT()
  ```
- `VideoGrant.CanPublish / CanSubscribe / CanPublishData` are `*bool`: **`nil`
  (unset) is not `false`.** The linter and grant logic must treat the three
  states distinctly. `CanPublishSources []string` restricts to `microphone`,
  `camera`, `screen_share`, `screen_share_audio`.
- SIP: `at.SetSIPGrant(&auth.SIPGrant{Admin: ..., Call: ...})`.
- Verify webhooks — never trust an unsigned event:
  ```go
  event, err := webhook.ReceiveWebhookEvent(r, auth.NewSimpleKeyProvider(apiKey, apiSecret))
  ```
- `exp` gates only the initial connection; LiveKit auto-refreshes connected
  clients, so use short TTLs (≤ 1h). `nbf`-based revocation is Cloud-only —
  document it in FINDINGS, don't build around it.

Least-privilege grant templates for `hardened/` (see `spec.md` §3):
- Listener: `RoomJoin` + `CanSubscribe: true`, `CanPublish/CanPublishData: false`.
- Caller: `RoomJoin` + `CanPublish: true`, `CanPublishSources: ["microphone"]`,
  `CanSubscribe: true`. No `RoomAdmin`, no SIP. `room` and `identity` derived
  server-side, never from the request body.

## Go conventions

Simple beats clever. Write the boring, obvious version.

- Pragmatic and idiomatic: standard `net/http`, no framework, no DI container, no
  premature interfaces. Add an abstraction only when there is a second concrete
  caller — and in the twin servers, prefer duplication over abstraction anyway.
- Errors: wrap with context (`fmt.Errorf("mint token: %w", err)`); never ignore
  an `err`; return errors, don't `panic` in request paths. HTTP handlers return
  clean status codes and never leak internal error detail to the client body.
- `gofmt`/`goimports` clean; passes `go vet` and `govulncheck`. Pin the module
  to a specific SDK version in `go.mod`.
- Comments are concise and explain *why*, not *what* the code plainly says. In
  `vulnerable/`, a short comment naming the flaw (e.g. `// V3: roomAdmin on every
  token — over-broad grant`) helps the human reader map code to FINDINGS. Do not
  over-comment.
- Small files, small functions, obvious names. A reviewer should trace the token
  path top-to-bottom without jumping.
- `tokenlint` stays a single self-contained `main.go` with a table of check
  functions; keep its only real dependency a JWT decode (parse **without**
  verifying the signature — it inspects claims, it does not authenticate).

## Security requirements

The whole project *is* a demonstration of OWASP failures and their fixes. Apply
these standards to everything except the deliberately-vulnerable code.

### OWASP Top 10 (map, and get right in `hardened/`)

- **A01 Broken Access Control** — the core of this repo. Hardened tokens carry
  least-privilege grants; `room`/`identity` are server-derived from the
  authenticated principal, never client-supplied. No `RoomAdmin`/`roomCreate`/
  `ingressAdmin` on ordinary participants.
- **A02 Cryptographic Failures** — the API secret lives only in backend env and
  signs tokens server-side; it must never reach the browser or a log line.
- **A04 Insecure Design** — default deny. Grants are opt-in, minimal, and
  role-scoped; short TTLs by default.
- **A05 Security Misconfiguration** — no debug endpoints, no secret-echo, no
  permissive CORS in `hardened/`. `docker-compose.yml` uses documented dev creds
  only, clearly labeled non-secret.
- **A07 Identification & Auth Failures** — hardened endpoint is session-gated
  (the simple demo session `spec.md`/`PLAN.md` describe); no anonymous token
  minting.
- **A08 Software & Data Integrity** — **verify LiveKit webhook signatures**
  before acting (V5). Pin dependencies; CI runs `govulncheck` and `pip-audit`.
- **A09 Logging Failures** — log security-relevant events (token issuance, auth
  failures, rejected webhooks) **without** logging secrets or full tokens.

### OWASP LLM Top 10 (the `agent/`)

The agent is a trivial echo/assistant and should stay that way, but apply the
relevant controls so the demo is honest:

- **LLM01 Prompt Injection** — treat participant audio/transcripts and room
  metadata as untrusted input; never let them alter system instructions or
  trigger privileged actions.
- **LLM02 Insecure Output Handling** — treat model output as untrusted; do not
  feed it into shell, eval, or unescaped sinks.
- **LLM06 Sensitive Information Disclosure** — the agent must not echo secrets,
  tokens, or env into the room or logs.
- **LLM08 Excessive Agency** — the agent gets no tools/permissions it doesn't
  need; it joins with a least-privilege token like any other participant, never
  an admin one.
- **LLM10 Unbounded Consumption** — keep any model/provider keys server-side and
  out of the client and git.

## Secrets — non-negotiable

- Never commit real secrets. `.env` is git-ignored; only `.env.example` with
  placeholders is tracked. `docker-compose.yml` uses the public dev pair
  `devkey`/`secret`, documented as a throwaway dev credential, never a real one.
- Fixture tokens in `tokenlint/fixtures/` are signed with a **fake, documented**
  throwaway secret. Say so next to them.
- CI runs `gitleaks`; keep `main` green. Allowlist the known dev/fake creds in
  `.gitleaks.toml` so they don't trip the gate, and don't add a real leak to
  main to test it.

## Commit & workflow discipline

- Commit in logical steps that tell the security story: scaffold → vulnerable →
  hardened → linter → exploits → findings → CI. The history is part of the
  deliverable.
- After writing both servers, fill `FINDINGS.md`'s `Where: file:line` references
  from the real line numbers.
- Verify before claiming done: `go build ./...`, `govulncheck ./...`, run
  `tokenlint` over every fixture and assert exit codes, and run each `exploits/`
  script against the vulnerable server ("SUCCEEDED") and the hardened server
  ("BLOCKED"). Don't gold-plate the app — effort goes into the token layer, the
  linter, and FINDINGS.md.
