Build Spec: livekit-secure-twin

A hand-off document for a Claude Code agent. This describes a complete, buildable project. Read it top to bottom before writing code. The goal is a small LiveKit voice-agent app built twice — a vulnerable version and a hardened version — plus a standalone token linter and a findings writeup that maps each vulnerability to its fix.

The point of the project is not the app. It is the security narrative: demonstrating deep understanding of LiveKit's JWT access-token and grant model by shipping realistic mistakes and their least-privilege fixes side by side.


1. What "done" looks like

A public GitHub repo named livekit-secure-twin containing:


A working LiveKit voice-agent app in a vulnerable/ variant and a hardened/ variant that share the same UI and agent, differing only in the token/auth layer.
A standalone tokenlint CLI that decodes a LiveKit JWT and flags dangerous grants.
A FINDINGS.md that documents each vulnerability: what it is, the exploit, the fix, the LiveKit grant/API involved, and how you'd catch it in code review.
A CI workflow that runs secret scanning, dependency audit, and the token linter against a set of known-bad fixture tokens.
A README.md that frames the project and links the findings.


Success criteria: a security engineer can clone the repo, read FINDINGS.md, run tokenlint against the fixtures, and understand every issue in under 15 minutes. Both app variants should actually run against LiveKit Cloud (free tier) or a local livekit-server.


2. Tech stack (keep it small)


Backend / token service: Go (preferred — matches the author's stack and LiveKit's own server SDK is idiomatic Go) using github.com/livekit/server-sdk-go and github.com/livekit/protocol/auth. Python with livekit-api is an acceptable fallback if Go friction is high.
Agent: LiveKit Agents framework (Python livekit-agents, simplest path to a working voice agent). A trivial echo/assistant agent is fine — the agent is not the point.
Frontend: the official LiveKit React voice-agent starter (livekit/agents-playground or the React quickstart). Do not build a custom UI; use the starter and only change where the token comes from.
Token linter: Go, single file, no external deps beyond a JWT decode (parse without verifying signature is fine — the linter inspects claims, it does not authenticate).
CI: GitHub Actions. gitleaks for secret scanning, govulncheck (Go) / pip-audit (Python) for deps, and a step that runs tokenlint against fixture tokens and asserts exit codes.


Do not add databases, auth providers, or extra services. Where the hardened app needs "real auth," a hardcoded demo session (single signed cookie or a static bearer the README explains) is enough to demonstrate the pattern without scope creep.


3. LiveKit auth model — ground truth for this project

Every vulnerability below is a misuse of this model, so implement against these facts (from LiveKit docs):


A LiveKit access token is a JWT signed with your API secret. The frontend passes it to connect to a room.
Because signing needs the API secret, tokens must be minted on a backend, never in the browser. LiveKit's own TokenSource abstraction exists so the frontend never sees the secret.
Decoded token payload fields: exp (expiry), iss (API key), sub (participant identity), nbf (not-before), video (grant object), sip (SIP grant), metadata, attributes.
Video grant properties (the security-critical ones): roomCreate, roomList, roomJoin, roomAdmin (moderate/kick), roomRecord, ingressAdmin, room (name), canPublish, canPublishData, canPublishSources (restrict to camera/microphone/screen_share/screen_share_audio), canSubscribe, canUpdateOwnMetadata, hidden.
SIP grant: admin (manage trunks/dispatch), call (place outbound calls).
Expiry: exp only gates the initial connection. Set a short TTL (e.g. SetValidFor(time.Hour) or less). LiveKit auto-refreshes for connected clients.
Webhooks: LiveKit signs webhook requests; the receiver must verify the signature against the API secret (auth.NewTokenVerifier / the server SDK's WebhookReceiver) before trusting events.
Token revocation (removing a participant / changing permissions) is a LiveKit Cloud feature keyed on nbf; self-hosted relies on short TTLs. Mention this in findings; don't build around Cloud-only behavior.


Least-privilege examples to implement in the hardened variant:


Listener token: roomJoin: true, canSubscribe: true, canPublish: false, canPublishData: false.
Caller token: roomJoin: true, canPublish: true, canPublishSources: ["microphone"], canSubscribe: true.
No roomAdmin, no sip, room and sub derived server-side, exp short.



4. Repo layout

livekit-secure-twin/
  README.md
  FINDINGS.md
  .github/workflows/ci.yml
  .gitignore                 # env files, secrets, build artifacts
  .env.example               # LIVEKIT_URL, LIVEKIT_API_KEY, LIVEKIT_API_SECRET (placeholders only)
  vulnerable/
    server/                  # insecure token endpoint
    README.md                # "do not deploy" banner + how to run
  hardened/
    server/                  # secure token service
    README.md
  agent/                     # shared LiveKit agent (Python livekit-agents)
  frontend/                  # LiveKit React starter, points at whichever server via env
  tokenlint/
    main.go                  # the linter
    fixtures/                # sample good/bad JWTs for CI
    README.md

Keep agent/ and frontend/ shared and variant-agnostic — only the server URL they call changes, via an env var. This makes the diff between vulnerable and hardened land entirely in the token layer, which is the story.


5. The vulnerabilities to implement (vulnerable/ branch)

Implement each as real, runnable code — not comments. Each maps to a finding in FINDINGS.md.

V1 — Secret exposed / client-side token minting.
The vulnerable server exposes the API secret to the frontend (or the frontend mints its own token with an embedded secret). Demonstrates the cardinal sin: anyone who loads the page can forge tokens for any room.
Fix (hardened): secret lives only in the backend env; frontend receives a finished token from an authenticated endpoint.

V2 — Unauthenticated, attacker-controlled token endpoint.
POST /token accepts {room, identity} from the request body with no auth and echoes back a token for exactly those values. An attacker joins any room as anyone.
Fix: endpoint requires a session; room is derived from the user's authorized context and identity from the authenticated principal, never from the body.

V3 — Over-broad grants.
Every issued token sets roomAdmin: true and full canPublish with no canPublishSources restriction. Any participant can moderate, kick, or screen-share.
Fix: role-scoped least-privilege grants (see section 3 examples). Listeners can't publish; callers restricted to microphone.

V4 — Missing / excessive token expiry.
Tokens are minted with no exp (or a multi-day TTL). A leaked token is a permanent key.
Fix: short TTL, rely on LiveKit refresh. Document the Cloud vs self-hosted revocation nuance.

V5 — Unverified webhook receiver.
An endpoint consuming LiveKit webhooks (room_started, participant_joined) acts on them without verifying the request signature. Anyone can POST forged events to trigger app behavior.
Fix: verify the signature against the API secret before processing; reject on mismatch.

V6 — SIP grant handed to normal users.
Tokens include sip: {admin: true, call: true}, letting ordinary participants place outbound calls (toll fraud / abuse vector).
Fix: no SIP grant for non-telephony participants; if SIP is needed, a separate narrowly-scoped path.

Optional stretch (only if time allows, clearly label as extra): V7 — secrets committed to git history (add then remove in a way gitleaks catches), demonstrating the CI secret-scan gate.

For each vulnerability keep the vulnerable and hardened implementations as close as possible so the git diff is the teaching artifact.


6. The token linter (tokenlint/)

A single-file Go CLI. Behavior:


tokenlint <jwt> or tokenlint --file token.txt — decodes the JWT without verifying the signature (it inspects claims, not authenticity) and prints the grants in human-readable form.
Emits findings and sets a non-zero exit code when it sees dangerous patterns:

roomAdmin: true on a token whose identity/role isn't flagged admin.
No exp, or exp more than a configurable max TTL (default 1h) beyond nbf/iat.
canPublish: true with no canPublishSources restriction (wildcard publish).
Any sip grant present.
roomCreate / ingressAdmin / roomRecord on a non-admin token.
room empty while roomJoin/roomAdmin set.



--json flag for machine-readable output (so CI can assert on it).
Exit codes: 0 clean, 1 findings present, 2 malformed token.


Ship fixtures/ with a handful of tokens: one clean least-privilege token, and one per vulnerability class (over-broad, no-expiry, sip-enabled, wildcard-publish). CI runs the linter over each and asserts the expected exit code and finding. Generate fixtures with a tiny helper script (checked in) using the LiveKit server SDK and a throwaway secret — never a real secret.


7. FINDINGS.md format

One section per vulnerability (V1–V6, +V7 if built). Each section:

## V3 — Over-broad grants (roomAdmin + wildcard publish)

**Severity:** High
**Where:** vulnerable/server/token.go:<line>
**LiveKit surface:** video grant — roomAdmin, canPublish, canPublishSources

**What's wrong:** <plain-English description>

**Exploit:** <concrete steps an attacker takes>

**Fix:** <what the hardened variant does, with the grant diff>

**Detect in review:** <what a reviewer greps for / what tokenlint flags>

Keep it factual and concise; this doc is what a hiring manager actually reads.


8. CI (.github/workflows/ci.yml)

Jobs:


secret-scan: run gitleaks detect on the repo. (V7 fixture, if built, lives on a branch or is contrived so the main branch stays clean — don't fail the default build on purpose; instead include a gitleaks config and a passing run.)
deps: govulncheck ./... for Go modules; pip-audit for the Python agent.
tokenlint: build the linter, run it over every file in tokenlint/fixtures/, assert exit codes and (with --json) that each expected finding is present. This is the job that proves the tooling works.
build: compile Go servers + linter; pip install the agent to catch import breakage.


Keep it fast and green on main.


9. README.md framing

Lead with the one-paragraph pitch: a LiveKit voice app built twice to demonstrate its JWT token and grant model, with a linter and documented findings. Include: a diagram or table of the six findings, run instructions for both variants (needs a free LiveKit Cloud key in .env, never committed), and a prominent "the vulnerable/ variant is intentionally insecure — do not deploy" banner. Link FINDINGS.md and tokenlint/.


10. Guardrails for the building agent


Never commit real secrets. .env is git-ignored; only .env.example with placeholders is tracked. Fixture tokens are signed with a throwaway secret documented as fake.
Use the current LiveKit server SDK APIs (server-sdk-go, protocol/auth). If an API differs from this spec, prefer the SDK's actual signatures and note the deviation in a commit message.
Keep the vulnerable/hardened diff minimal and legible — resist refactoring the two into abstractions that hide the difference.
Don't gold-plate the app or agent. A working echo agent and the stock React starter are sufficient. Time goes into the token layer, the linter, and FINDINGS.md.
Commit in logical steps (scaffold → vulnerable variant → hardened variant → linter → findings → CI) so the git history itself tells the security story.
When unsure about a LiveKit grant's exact name or behavior, check https://docs.livekit.io/frontends/reference/tokens-grants/ rather than guessing.



11. Suggested build order


Scaffold repo, .gitignore, .env.example, README skeleton.
Shared agent/ (echo agent) + frontend/ (React starter) wired to a TOKEN_SERVER_URL env var.
vulnerable/server implementing V1–V6. Confirm the app connects and runs.
hardened/server — copy, then fix each finding with least-privilege grants, server-derived identity/room, short TTL, webhook verification, no SIP.
tokenlint + fixtures. Verify it flags the vulnerable tokens and passes the clean one.
FINDINGS.md from the real line numbers in the two servers.
CI workflow; get it green.
Final README pass with the findings table and run instructions.
