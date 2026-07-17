# livekit-secure-twin

A LiveKit voice-agent app built **twice** — a `vulnerable/` variant and a
`hardened/` variant that share the same agent and frontend and differ **only** in
the token/auth layer — to demonstrate LiveKit's JWT access-token and grant model.
It ships with `tokenlint`, a CLI that decodes a LiveKit token and flags dangerous
grants; runnable `exploits/` that prove each flaw; and a
[`FINDINGS.md`](FINDINGS.md) that maps every vulnerability to its fix.

The point is the **security narrative**, not the app: realistic auth mistakes and
their least-privilege fixes, side by side, so the git diff is the lesson.

> ⚠️ **The `vulnerable/` variant is intentionally insecure. Do not deploy it.**
> It exists to demonstrate common mistakes. No real secrets are committed
> anywhere in this repo.

MIT licensed, no warranty.

## The findings at a glance

| ID | Vulnerability | Severity | LiveKit surface | Fix (in `hardened/`) |
|----|---------------|----------|-----------------|----------------------|
| V1 | API secret exposed / client-side token minting | Critical | signing key | secret stays server-side; frontend gets a finished token |
| V2 | Unauthenticated, body-controlled token endpoint | Critical | `roomJoin`, identity | session-gated; room + identity derived server-side |
| V3 | Over-broad grants (`roomAdmin` + wildcard publish) | High | `roomAdmin`, `canPublish`, `canPublishSources` | role-scoped least-privilege grants |
| V4 | Missing / excessive token expiry | Medium | `exp` | short TTL, rely on LiveKit refresh |
| V5 | Unverified webhook receiver | High | webhook signature | verify signature before acting |
| V6 | SIP grant handed to normal users | High | `sip.admin`, `sip.call` | no SIP grant for ordinary participants |

Full write-up — exploit steps, the grant diff, and how to catch each in review —
is in [`FINDINGS.md`](FINDINGS.md).

## How it fits together

```
frontend  ──asks for token──▶  token server  ──mints JWT──▶  frontend joins room
(shared)                       vulnerable/ OR hardened/                    │
                                                                           ▼
agent (shared) ───────────────────────────────────────────────▶  local livekit-server
```

`agent/` and `frontend/` are shared and variant-agnostic. Only the token server
they call changes, via the `TOKEN_SERVER_URL` env var — so the entire
vulnerable ↔ hardened difference lives in the token layer.

## Prerequisites

- **Go** 1.26+
- **Docker** (runs a local `livekit-server`; no LiveKit Cloud account needed)
- **Python** 3.10+ (for the agent) and **Node.js** 18+ (for the frontend)
- Optional, for the full audit: `govulncheck`, `gitleaks`, `pip-audit`
  (`make tools` installs the Go one)

Everything is driven by the [`Makefile`](Makefile) — run `make` to list targets.

## Quickstart

### Build and run

1. **Clone and create your env file.** The defaults already match the local dev
   server, so no editing is needed to run locally:
   ```bash
   git clone https://github.com/nazufel/livekit-secure-twin && cd livekit-secure-twin
   cp .env.example .env
   ```
2. **Start the local LiveKit server** (uses the public dev credentials
   `devkey` / `secret` — not real secrets):
   ```bash
   make up
   ```
3. **Run a token server.** Pick the variant you want to demonstrate:
   ```bash
   make vulnerable   # the intentionally insecure server (demo only)
   #   — or —
   make secure       # the hardened, least-privilege server
   ```
4. **Run the voice agent** in a second terminal:
   ```bash
   make install-agent   # first time only
   make agent
   ```
5. **Open the frontend** in a third terminal, then visit the printed URL and join
   the room:
   ```bash
   make frontend
   ```

### Test and audit

6. **Lint a token.** Decode any LiveKit JWT and flag dangerous grants (exit code
   `0` clean, `1` findings, `2` malformed):
   ```bash
   make tokenlint
   ./bin/tokenlint --file token.txt      # or: ./bin/tokenlint <jwt>
   ./bin/tokenlint --json <jwt>          # machine-readable
   ```
7. **Prove the exploits.** With a token server running, run the exploit suite —
   each prints `SUCCEEDED` against `vulnerable`, `BLOCKED` against `hardened`:
   ```bash
   make exploit-vulnerable   # while `make vulnerable` is running
   make exploit-secure       # while `make secure` is running
   ```
8. **Run the full security audit** (the same checks CI runs — linter over the
   fixture tokens, `govulncheck`, `pip-audit`, `gitleaks`):
   ```bash
   make audit
   ```

Stop the local server when you're done with `make down`.

## Make targets

| Target | What it does |
|--------|--------------|
| `make up` / `make down` | start / stop the local livekit-server |
| `make vulnerable` | build + run the **insecure** token server (demo only) |
| `make secure` | build + run the hardened token server |
| `make agent` / `make frontend` | run the shared agent / frontend |
| `make build` | compile all Go (servers, tokenlint, exploits) |
| `make tokenlint` | build the linter to `./bin/tokenlint` |
| `make fixtures` | regenerate the linter's fixture tokens |
| `make exploit-vulnerable` / `make exploit-secure` | run the exploit suite |
| `make audit` | full security audit (mirrors CI) |
| `make test` / `make vet` | Go tests / `go vet` |

## Repo layout

```
vulnerable/server/   insecure Go token endpoint (intentional V1–V6)
hardened/server/     hardened Go token service (the fixes)
agent/               shared Python livekit-agents echo agent
frontend/            stock LiveKit React starter, env-pointed at a token server
tokenlint/           single-file Go JWT-grant linter + fixtures + generator
exploits/            runnable proof-of-exploit per vulnerability
docker-compose.yml   local livekit-server (dev credentials)
FINDINGS.md          per-vulnerability write-up
```

## Security & secrets

- **No real secrets are committed.** `.env` is git-ignored; only `.env.example`
  (placeholders) is tracked. The Docker server and the linter fixtures use
  documented throwaway dev credentials, never real keys.
- CI runs secret scanning (`gitleaks`), dependency audits (`govulncheck`,
  `pip-audit`), and the token linter over known-bad fixtures on every push.
- See [`FINDINGS.md`](FINDINGS.md) for the OWASP-aligned analysis of each issue.

## License

[MIT](LICENSE). Provided for education, with no warranty.
