# frontend

The demo uses the **stock LiveKit React starter** — this project deliberately does
not ship a custom UI. The only thing that changes is where the token comes from:
point the starter at whichever token server you're running.

## Set it up

Drop the official starter into this directory, e.g.:

```bash
# from the repo root
npx create-next-app -e https://github.com/livekit-examples/agent-starter-react frontend
# (or clone https://github.com/livekit/agents-playground into frontend/)
```

Then wire it to a running token server. The starter fetches a token from a
configurable endpoint — set it to this project's server:

```
# frontend/.env.local
NEXT_PUBLIC_LIVEKIT_URL=ws://localhost:7880
TOKEN_SERVER_URL=http://localhost:8080   # vulnerable or hardened
```

For the **hardened** server, requests must carry a demo bearer (see
[`../hardened/README.md`](../hardened/README.md)); adjust the starter's token
fetch to send `Authorization: Bearer demo-alice-caller`.

## Run

```bash
make up
make secure        # or: make vulnerable
make frontend      # cd frontend && npm install && npm run dev
```

> `make frontend` expects a starter to be present here. Until then it prints this
> instruction instead of failing confusingly.
